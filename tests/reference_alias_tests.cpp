// A relocation can record a library alias of its target: the weak-external-v1 record by which a library declares
// another name for the target, as OLDNAMES.LIB declares _open for __open.
#include "../src/diff_image_comparison_cache.hpp"
#include "../src/diff_image_store.hpp"
#include "../src/diff_project.hpp"
#include "../src/name_mapping_guard.hpp"
#include "../src/project_read_access.hpp"
#include "../src/reference_selection.hpp"
#include "../src/revision_editor.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/fold.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/weak.hpp"
#include "test_case.hpp"
#include <array>
#include <fstream>
#include <functional>
#include <iterator>

using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                              {{"oldnames", "OLDNAMES.LIB (one record per byte)", std::string(64, 'a'), "64"}}});
    p.extra_tables.push_back({"evidence/oldnames.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void library_module(Project& p, const std::string& name)
{
    const auto id = "oldnames-" + name;
    p.modules.push_back({id, "oldnames/" + name, "oldnames/" + name + ".obj", "modules/" + id + ".toml", ModuleOrigin::Library});
}
void alias(Project& p, std::string id, std::string module, std::string name, std::string fallback)
{
    p.extra_tables.back().rows.push_back({std::move(id), "weak-external-v1", std::move(fallback), "oldnames", "1",
                                          "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"" + module + "\",\"name\":\"" +
                                              name + "\",\"fallback_kind\":\"symbol\",\"search\":3}"});
}
// The fixture's original reads _External at 0x402000. As __open, with OLDNAMES's _open -> __open.
Project open_project(const testing::DiffFixture& fixture)
{
    auto p = fixture.project;
    p.id = "project";
    p.symbols[1].name = "__open";
    enable(p);
    library_module(p, "open");
    alias(p, "alias-open", "oldnames-open", "_open", "external");
    return p;
}
std::string file_text(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}
// Every file of a folder, by its path in the folder. The version of diffzilla in a package is left out.
void update_export_id(std::map<std::string, std::string>& files)
{
    auto& manifest = files.at("export.toml");
    const auto tail = manifest.rfind("export_id = ");
    need(tail != std::string::npos, "The package manifest has no export ID");
    manifest.erase(tail);
    std::string framed;
    const auto length = [&](std::uint64_t n) { for (unsigned i = 0; i < 8; ++i) framed += static_cast<char>(n >> (8 * i)); };
    for (const auto& [name, bytes] : files) { length(name.size()); framed += name; length(bytes.size()); framed += bytes; }
    manifest += "export_id = \"" + sha256(framed) + "\"\n";
}

// The export ID covers the exporter version, so the package is digested as the 0.4.3 build that gave the fixed
// values would have written it, after checking that its ID and version are this build's.
std::string folder_digest(const fs::path& root)
{
    std::map<std::string, std::string> files;
    for (const auto& entry : fs::recursive_directory_iterator(root))
        if (entry.is_regular_file()) files.emplace(fs::relative(entry.path(), root).generic_string(), file_text(entry.path()));
    if (files.contains("export.toml")) {
        auto& manifest = files.at("export.toml");
        const auto original = manifest;
        update_export_id(files);
        need(manifest == original, "The export ID does not match the package");
        constexpr std::string_view version = "exporter_version = \"" EXPECTED_EXPORTER_VERSION "\"\n";
        const auto at = manifest.find(version);
        need(at != manifest.npos, "The exporter version differs from the project version");
        manifest.replace(at, version.size(), "exporter_version = \"0.4.3\"\n");
        update_export_id(files);
    }
    std::string list;
    for (auto& [path, text] : files) {
        if (const auto at = text.find("exporter_version = "); at != text.npos) text.erase(at, text.find('\n', at) - at);
        list += path + " " + sha256(text) + "\n";
    }
    return sha256(list);
}

// Values that a build from before the alias field (commit 11517098) gave for the same inputs. A project whose
// relocations have no alias keeps its files, exports, cache keys and digests. The keys are those of the rule for
// jump tables in front of functions (image-comparison/v7), which changed every key on its own.
TEST_CASE(projects_without_aliases_keep_their_fixed_values)
{
    test::TempDir root("reference-alias-fixed");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    std::map<std::string, std::string> values;
    auto plain = fixture.project;
    plain.id = "project";
    for (const auto& [name, project] : {std::pair{std::string("plain"), plain}, std::pair{std::string("weak"), open_project(fixture)}}) {
        const auto path = root.path() / name;
        save_project_new(project, path);
        const auto snapshot = load_project_snapshot(path);
        values[name + " project"] = snapshot.project().digest;
        ExportOptions physical, unfolded;
        physical.mode = ExportMode::Physical;
        unfolded.mode = ExportMode::Unfolded;
        export_project(snapshot, image, root.path() / (name + "-physical"), std::nullopt, nullptr, physical);
        values[name + " physical"] = folder_digest(root.path() / (name + "-physical"));
        export_project(snapshot, image, root.path() / (name + "-unfolded"), std::nullopt, nullptr, unfolded);
        values[name + " unfolded"] = folder_digest(root.path() / (name + "-unfolded"));
        export_module(snapshot, image, "unit", root.path() / (name + "-module"));
        values[name + " module"] = folder_digest(root.path() / (name + "-module"));
        // The digests include the project's folder, so they get a fixed one.
        auto placed = snapshot.project();
        placed.root = "project";
        const auto fixed_root = detail::ProjectReadAccess::borrow(placed);
        values[name + " mapping"] = d::image_mapping_revision_digest(fixed_root);
        values[name + " comparison"] = d::image_comparison_revision_digest(fixed_root, false);
        values[name + " names"] = detail::names_mapping_guard(fixed_root);
        const auto model = load_project_read_view(path);
        Listing listing(model, &image);
        const auto input = d::project_symbol_input(model, image, listing, "entry");
        values[name + " key"] = sha256(d::image_comparison_key("unit", "evidence", input, input, {}));
    }
    const std::map<std::string, std::string> fixed{
        {"plain comparison", "c4f9c2b44121b8211fdbbda2ba0679d45a12c54ff15c1742876f68934c4e67d2"},
        {"plain key", "715b39e92cb6d058b8bef240a102bc41abe145f8bf66ee51af9ddb08cb108ae0"},
        {"plain mapping", "ce1b3fa2a1922b6646a08dce276c439dfd5583038766dc46f03b40d493d46851"},
        {"plain module", "325da4ac0f397e2451fb747e9164e77ca2438353593d003417424b87935926fb"},
        {"plain names", "8313efa611f9297a00952e215d8522220a0626925ccb64f9270f1ffdd1a5d6ee"},
        {"plain physical", "ae664e32684d7f661966834e8f523672007722f45c05a02c8180f6167aef381e"},
        {"plain project", "40613374841600701829bb1af77a93599cc5892d2d88650af045fd55d3f62aef"},
        {"plain unfolded", "43cb719fee4c7e55da7b4d25aa25574e012d0d14e2fd199391fc96ea9fd72211"},
        {"weak comparison", "c35955607839cb494aa143ab99f3cd21ec82bff9632ddcc021249d58c781bfd1"},
        {"weak key", "023fed289b55bcba39a90c6267b7b2630762e39493b9554f1009a670b1c4815b"},
        {"weak mapping", "18b3b5dc7265dfaf73be98fb9a3a9a6851c2d7f9886d49eba4e386eb56e2469b"},
        {"weak module", "7d03c8c2360c7b01412a7f3dc13b28946958781879460caa786721a752eb81a0"},
        {"weak names", "e9b823176a4bf8e906557fdf70c6afb9841d23da0d9f2ee24b9bed2e4babf698"},
        {"weak physical", "edc15c8494b2838f0bc94b2bbb380fc6e8839c321e6f19ea881d5f0515f7fd7a"},
        {"weak project", "f521cf767cb59befb7a7472c499aaa4d9efcdb646d402b612c6b19c4a3307193"},
        {"weak unfolded", "9a9b7d904df002701ef278bcc8cfdbf618ccbaa3ea328fcddfd0d9f7b4f231b5"},
    };
    std::string wrong;
    for (const auto& [name, value] : values)
        if (const auto at = fixed.find(name); at == fixed.end() || at->second != value) wrong += "\n        {\"" + name + "\", \"" + value + "\"},";
    need(wrong.empty() && values.size() == fixed.size(), "Fixed values changed:" + wrong);
}
using Uses = std::vector<ClearedReferenceAlias>;
using Ids = std::vector<StableId>;
template <class F> void refuses(F f, std::initializer_list<std::string_view> messages)
{
    try {
        f();
    } catch (const ValidationError& error) {
        for (const auto message : messages)
            need(std::string_view(error.what()).find(message) != std::string_view::npos,
                 std::string(error.what()) + " -- expected: " + std::string(message));
        return;
    }
    need(false, "Expected refusal: " + std::string(*messages.begin()));
}
ProjectReference& reference(Project& p, std::string_view id = "field")
{
    return *std::ranges::find(p.references, id, &ProjectReference::id);
}
const ProjectReference& reference(const Project& p, std::string_view id = "field")
{
    return *std::ranges::find(p.references, id, &ProjectReference::id);
}
std::string alias_of(const Project& p, std::string_view id = "field") { return reference(p, id).alias_id; }
// The alias records. Loading gives the tables other paths and another order.
template <class P> auto& records(P& p)
{
    return std::ranges::find_if(p.extra_tables, [](const auto& table) { return table.path.starts_with("evidence/"); })->rows;
}
// Two defaults with one alias each, and neighbors of the reference: one without a value, one with an absolute value.
Project full_project(const testing::DiffFixture& fixture)
{
    auto p = open_project(fixture);
    p.symbols.push_back({"close", "__close", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    p.symbols.push_back({"fixed", "__fixed", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    p.symbols.back().absolute_value = 8;
    library_module(p, "close");
    alias(p, "alias-close", "oldnames-close", "_close", "close");
    p.references.push_back({"neighbor", "code", Rva{0x1010}, RelocationKind::Dir32, "external", 0});
    p.references.push_back({"valued", "code", Rva{0x1020}, RelocationKind::Dir32, "fixed", 0});
    p.references.back().observed_absolute_value = 8;
    p.references.push_back({"far", "code", Rva{0x50000}, RelocationKind::Dir32, "external", 0});
    p.references.push_back({"far-valued", "code", Rva{0x90000}, RelocationKind::Dir32, "fixed", 0});
    p.references.back().observed_absolute_value = 8;
    derive_format_state(p);
    return p;
}
ProjectSnapshot saved(const Project& p, const fs::path& path)
{
    save_project_new(p, path);
    return load_project_snapshot(path);
}
RelocationOperation relocation(StableId id, std::optional<StableId> target, std::optional<StableId> alias_id)
{
    RelocationOperation operation;
    operation.id = std::move(id);
    operation.patch.target_id = std::move(target);
    operation.patch.alias_id = std::move(alias_id);
    return operation;
}
// Saves the changes, and gives the snapshot and the IDs of the journal.
std::pair<ProjectSnapshot, Ids> commit(ProjectEditor& editor)
{
    const auto changes = editor.prepare_save("Edit");
    auto result = commit_project_changes(editor.base(), changes);
    return {std::move(result.snapshot), Ids(changes.entities().begin(), changes.entities().end())};
}
std::size_t columns(const ProjectSnapshot& snapshot, std::string_view id)
{
    const auto& p = snapshot.project();
    return parse_csv(p.files.at(reference(p, id).file)).front().size();
}
void write(const fs::path& file, const std::string& text) { std::ofstream(file, std::ios::binary) << text; }

TEST_CASE(files_have_the_column_and_key_only_while_an_alias_is_set)
{
    test::TempDir root("reference-alias-files");
    testing::DiffFixture fixture(root, true);
    const auto folder = root.path() / "full";
    save_project_new(full_project(fixture), folder);
    // Other programs write rows in their own order and spelling, which the new column must not change.
    for (const auto& entry : fs::directory_iterator(folder / "relocs")) {
        auto rows = file_text(entry.path());
        const auto first = rows.find('\n') + 1, second = rows.find('\n', first) + 1;
        if (second < rows.size()) rows = rows.substr(0, first) + rows.substr(second) + rows.substr(first, second - first);
        if (const auto at = rows.find("accepted,"); at != std::string::npos) rows.replace(at, 8, "\"accepted\"");
        std::ofstream(entry.path(), std::ios::binary) << rows;
    }
    const auto original = load_project_snapshot(folder);
    need(columns(original, "field") == 10 && columns(original, "far") == 9 && columns(original, "far-valued") == 10,
         "The fixture does not have partitions of 9 and 10 columns");
    const auto before = original.project().files.materialize();
    ProjectEditor editor(original);
    const std::vector<Operation> both{relocation("field", {}, "alias-open"), relocation("far", {}, "alias-open")};
    need(apply_operations(editor, both, "Set aliases").changed, "The alias was not set");
    const auto [set, ids] = commit(editor);
    need(alias_of(set.project()) == "alias-open" && alias_of(set.project(), "far") == "alias-open"
             && alias_of(set.project(), "neighbor").empty(), "The alias was not saved");
    need(reference(set.project(), "valued").observed_absolute_value == 8u, "The absolute observation was lost");
    need(columns(set, "field") == 11 && columns(set, "far") == 11 && columns(set, "far-valued") == 10, "The headers are wrong");
    need(file_text(folder / "project.toml").find("reference_alias_version = 1\n") != std::string::npos, "The key is missing");
    need(set.project().required_features == original.project().required_features, "An alias changed the features");
    for (const auto& [file, text] : set.project().files.view())
        need(file == "project.toml" || file.starts_with("relocs/") || before.at(file) == text, "Another file changed: " + file);
    need(load_project(folder).digest == set.project().digest, "The saved project does not load");
    need(save_reference(set, reference(set.project(), "neighbor")).empty(), "An unchanged relocation was saved");
    ProjectEditor clearing(set);
    const std::vector<Operation> neither{relocation("field", {}, ""), relocation("far", {}, "")};
    need(apply_operations(clearing, neither, "Clear").changed, "The alias was not cleared");
    const auto [cleared, cleared_ids] = commit(clearing);
    need(cleared.project().files.materialize() == before, "Clearing the aliases did not give the original files");
    need(ids == Ids{"far", "field", "project"} && cleared_ids == ids, "The first or last alias lists other records");

    // The key and the rows have to agree.
    const std::string key = "reference_alias_version = 1\n";
    const auto manifest = file_text(folder / "project.toml");
    const auto at = manifest.find('\n', manifest.find("revision = ")) + 1;
    write(folder / "project.toml", manifest.substr(0, at) + key + manifest.substr(at));
    refuses([&] { (void)load_project(folder); }, {"must agree with reference_alias_version"});
    write(folder / "project.toml", manifest.substr(0, at) + "reference_alias_version = 2\n" + manifest.substr(at));
    refuses([&] { (void)load_project(folder); }, {"need a newer diffzilla"});
    auto aliased = full_project(fixture);
    reference(aliased).alias_id = "alias-open";
    const auto fresh = root.path() / "fresh";
    need(alias_of(saved(aliased, fresh).project()) == "alias-open", "A new project lost its alias");
    auto text = file_text(fresh / "project.toml");
    text.erase(text.find(key), key.size());
    write(fresh / "project.toml", text);
    refuses([&] { (void)load_project(fresh); }, {"must agree with reference_alias_version"});
}

TEST_CASE(only_a_library_alias_of_the_target_is_valid)
{
    test::TempDir root("reference-alias-valid");
    testing::DiffFixture fixture(root, true);
    auto good = full_project(fixture);
    for (const auto* id : {"field", "neighbor", "far"}) reference(good, id).alias_id = "alias-open";
    reference(good, "far").state = ReferenceState::Rejected;
    validate_structure(good);
    const auto changed = [&](auto change, std::initializer_list<std::string_view> messages) {
        auto p = good;
        change(p);
        refuses([&] { validate_structure(p); }, messages);
    };
    changed([](Project& p) { reference(p).alias_id = "missing"; }, {"'field'", "missing does not exist", "1 relocation is affected"});
    changed([](Project& p) { reference(p).alias_id = "external"; }, {"external does not exist or is not a weak-external-v1 record"});
    changed([](Project& p) {
        p.extra_tables.insert(p.extra_tables.begin(),
            {"aliases/seen.csv", metadata_schema(MetadataKind::Alias).header, {{"seen", "external", "_open", "oldnames", "1"}}});
        reference(p).alias_id = "seen";
    }, {"seen is an observed alias", "weak-external-v1", "link-aliases"});
    changed([](Project& p) { reference(p).alias_id = "alias-close"; }, {"(_close) has the default __close (close)", "target is external"});
    changed([](Project& p) { reference(p).target_id = "close"; }, {"(_open) has the default __open (external)", "target is close"});
    changed([](Project& p) { reference(p, "far").target_id.clear(); }, {"'far'", "target is empty"});
    changed([](Project& p) { reference(p).target_id = "anchor:code"; }, {"target is anchor:code"});
    // A change of the record, with every relocation that uses it.
    changed([](Project& p) { records(p).erase(records(p).begin()); },
            {"'field'", "alias-open does not exist", "3 relocations are affected; this is the first", "alias = \"\""});
    changed([](Project& p) { records(p).front()[2] = "close"; }, {"has the default __close", "3 relocations are affected"});
    changed([](Project& p) {
        p.contributions.push_back({"own", "oldnames-open", p.contributions[0].section_id, Rva{0x1100}, 4, SectionKind::Code, 1});
    }, {"(_open) is not a library alias", "module oldnames-open has allocations", "3 relocations are affected"});
    changed([](Project& p) {
        alias(p, "own", "unit", "_own", "external");
        reference(p).alias_id = "own";
    }, {"(_own) is not a library alias", "module unit has allocations"});

    // A project without weak records takes the short validation paths, which know nothing of aliases.
    auto plain = fixture.project;
    plain.id = "project";
    const auto snapshot = saved(plain, root.path() / "plain");
    const std::vector<Operation> set{relocation("field", {}, "alias-open")};
    ProjectEditor editor(snapshot);
    refuses([&] { (void)apply_operations(editor, set, "Set"); }, {"does not exist"});
    detail::RevisionEditor revisions(snapshot);
    refuses([&] { (void)revisions.apply(set, "Set"); }, {"does not exist"});
    auto replacement = snapshot.project().references.front();
    replacement.alias_id = "alias-open";
    refuses([&] { (void)revisions.replace_references("Set", {replacement}); }, {"does not exist"});
    refuses([&] { (void)save_reference(snapshot, replacement); }, {"does not exist"});
    need(!editor.is_dirty() && !revisions.is_dirty(), "A refused alias changed the draft");
}

TEST_CASE(edits_clear_the_alias_only_with_its_target)
{
    test::TempDir root("reference-alias-edits");
    testing::DiffFixture fixture(root, true);
    const auto snapshot = saved(full_project(fixture), root.path() / "mapping");
    ProjectEditor editor(snapshot);
    const auto apply = [&](const std::vector<Operation>& operations) {
        auto before = reference_aliases(editor.draft());
        (void)apply_operations(editor, operations, "Edit");
        return cleared_reference_aliases(std::move(before), editor.draft());
    };
    const Uses lost{{"field", "alias-open"}};
    const auto recorded = [&] { return alias_of(editor.draft()); };
    const auto set = [&] {
        (void)apply({relocation("field", "external", "alias-open")});
        need(recorded() == "alias-open", "The alias was not set");
    };
    set();
    need(apply({relocation("field", "external", {})}).empty() && recorded() == "alias-open", "The same target cleared the alias");
    need(apply({relocation("field", {}, "")}) == lost && recorded().empty(), "An empty alias did not clear it");
    set();
    need(apply({relocation("field", "close", {})}) == lost && reference(editor.draft()).target_id == "close",
         "Another target did not clear the alias");
    need(apply({relocation("field", "external", "alias-open")}).empty(), "A target with its alias was not set");
    need(apply({relocation("field", "close", {}), relocation("field", "external", {})}) == lost && recorded().empty(),
         "A target and back in one group kept the alias");
    set();
    refuses([&] { (void)apply({relocation("field", "close", "alias-open")}); }, {"has the default __open"});
    need(apply({relocation("field", "close", "alias-close")}).empty() && recorded() == "alias-close", "Another pair was refused");
    set();
    need(apply({RebindOperation{"field", "external"}}).empty() && recorded() == "alias-open", "The same target cleared the alias");
    need(apply({RebindOperation{"field", "close"}}) == lost && reference(editor.draft()).addend == -4, "A new target kept the alias");
    need(editor.undo() && recorded() == "alias-open" && editor.redo() && recorded().empty() && editor.undo(),
         "Undo and Redo did not restore the alias");
    // State, names and addend do not change which record is meant.
    ReferenceFilter one;
    one.ids = {"field"};
    need(apply({DecideOperation{one, ReferenceState::Rejected}}).empty() && apply({DecideOperation{one, ReferenceState::Accepted}}).empty()
             && recorded() == "alias-open", "A state change cleared the alias");
    SymbolPatch name;
    name.name = "__opened";
    need(apply({SymbolOperation{"external", EditMode::Update, name}}).empty() && recorded() == "alias-open",
         "Renaming the default cleared the alias");
    need(editor.apply("Rename the alias", [](Project& p) {
             auto& detail = std::ranges::find(records(p), "alias-open", [](const auto& row) { return row[0]; })->at(5);
             detail.replace(detail.find("_open\""), 5, "_0pen");
         }) && recorded() == "alias-open", "Renaming the alias cleared it");
    RelocationOperation removed;
    removed.id = "field";
    removed.mode = EditMode::Remove;
    need(apply({removed}).empty(), "A removed relocation is listed as one without its alias");
    need(editor.undo(), "The relocation did not come back");

    // The uses and the record change in one group, in either order.
    const auto request = root.path() / "request.toml";
    const std::string clear = "[[edit]]\nop = \"relocation\"\nid = \"field\"\nalias = \"\"\n";
    const std::string remove = "[[edit]]\nop = \"weak-declaration\"\nid = \"alias-open\"\nremove = true\n";
    const auto run = [&](const std::string& edits) {
        write(request, "schema_version = 1\ndescription = \"Remove the alias\"\nbase_digest = \"" + snapshot.project().digest + "\"\n" + edits);
        (void)apply_edit_request(editor, request);
    };
    refuses([&] { run(remove); }, {"alias-open does not exist", "1 relocation is affected"});
    for (const auto& edits : {clear + remove, remove + clear}) {
        run(edits);
        need(recorded().empty() && records(editor.draft()).size() == 1, "The record was not removed");
        need(editor.undo() && recorded() == "alias-open", "Undo did not restore the record and its use");
    }
}

// A whole record is the complete result: nothing is cleared without a message.
TEST_CASE(a_whole_record_replacement_is_the_complete_result)
{
    test::TempDir root("reference-alias-records");
    testing::DiffFixture fixture(root, true);
    const auto folder = root.path() / "mapping";
    const auto snapshot = saved(full_project(fixture), folder);
    detail::RevisionEditor revisions(snapshot);
    const auto recorded = [&] { return alias_of(revisions.draft().materialize()); };
    auto record = reference(snapshot.project());
    record.alias_id = "alias-open";
    need(revisions.replace_references("Set", {record}) && recorded() == "alias-open", "A replacement did not set the alias");
    auto stale = record;
    stale.target_id = "close";
    refuses([&] { (void)revisions.replace_references("Stale", {stale}); }, {"has the default __open"});
    need(revisions.replace_references("Strike out", detail::decided_references(revisions.draft(), {"field"}, ReferenceState::Rejected))
             && recorded() == "alias-open", "A bulk state change lost the alias");
    ProjectReference unknown;
    unknown.id = "nothing";
    refuses([&] { (void)revisions.replace_references("Unknown", {unknown}); }, {"replacement reference does not exist: nothing"});

    need(!save_reference(snapshot, record).empty(), "save_reference did not save the alias");
    const auto next = load_project_snapshot(folder);
    need(alias_of(next.project()) == "alias-open", "save_reference lost the alias");
    const auto rebound = rebind_project_reference(next.project(), "field", "close");
    need(rebound.alias_id.empty() && rebound.target_id == "close", "Changing the target kept the alias");
    need(!save_reference(next, rebound).empty(), "The new target was not saved");
    const auto last = load_project(folder);
    need(reference(last).target_id == "close" && alias_of(last).empty(), "The alias stayed after a new target");
}

// The journal lists the records whose values changed, not the neighbors that share their file.
TEST_CASE(the_journal_lists_only_changed_relocations)
{
    test::TempDir root("reference-alias-journal");
    testing::DiffFixture fixture(root, true);
    auto snapshot = std::make_unique<ProjectSnapshot>(saved(full_project(fixture), root.path() / "mapping"));
    const auto step = [&](const std::vector<Operation>& operations) {
        ProjectEditor editor(*snapshot);
        (void)apply_operations(editor, operations, "Edit");
        auto [next, ids] = commit(editor);
        snapshot = std::make_unique<ProjectSnapshot>(std::move(next));
        return ids;
    };
    need(step({relocation("field", {}, "alias-open")}) == Ids{"field", "project"}, "The first alias");
    need(step({relocation("neighbor", {}, "alias-open")}) == Ids{"neighbor"}, "A second alias");
    need(step({relocation("field", "close", {})}) == Ids{"field"}, "An alias that another target clears");
    need(step({relocation("neighbor", {}, "")}) == Ids{"neighbor", "project"}, "The last alias");
    // The split of a partition lists the records of each added or removed file, as release 0.4.3 does.
    ProjectEditor editor(*snapshot);
    std::set<StableId> expected{"field", "project"};
    need(editor.apply("Add many relocations", [&](Project& p) {
        for (unsigned n = 0; n < 4200; ++n) {
            p.references.push_back({"bulk-" + std::to_string(n), "code", Rva{0x2000 + 8 * n}, RelocationKind::Dir32, "external", 0});
            expected.insert(p.references.back().id);
        }
        reference(p).target_id = "external";
        reference(p).alias_id = "alias-open";
    }), "The relocations were not added");
    const auto changes = editor.prepare_save("Add many relocations");
    bool split = false;
    for (const auto& file : changes.files()) {
        if (!file.path.starts_with("relocs/") || file.before.has_value() == file.after.has_value()) continue;
        split = true;
        const auto rows = parse_csv(file.after ? *file.after : *file.before);
        for (std::size_t n = 1; n < rows.size(); ++n) expected.insert(rows[n][0]);
    }
    need(split && std::set<StableId>(changes.entities().begin(), changes.entities().end()) == expected, "A split lists other records");
}

// A file near the size limit has no room for the alias column of its rows. It is split, as when a row is added.
TEST_CASE(a_full_relocation_file_splits_for_the_first_alias)
{
    test::TempDir root("reference-alias-full");
    testing::DiffFixture fixture(root, true);
    auto p = open_project(fixture);
    for (unsigned n = 0; n < 3900; ++n)
        p.references.push_back({"bulk-" + std::string(64, 'x') + std::to_string(10000 + n), "code", Rva{0x2000 + 8 * n}, RelocationKind::Dir32,
                                "external", 0});
    const auto size_of = [](const Project& project, std::string_view id) { return project.files.at(reference(project, id).file).size(); };
    std::size_t padding = 0;
    {
        auto measured = p;
        save_project_new(measured, root.path() / "measure");
        const auto size = size_of(load_project(root.path() / "measure"), "field");
        need(size < 512 * 1024 - 4000, "The fixture's file is too large");
        padding = (512 * 1024 - 2000 - size) / 3900;
    }
    for (auto& value : p.references)
        if (value.id.starts_with("bulk-")) value.id.insert(5, padding, 'y');
    const auto snapshot = saved(p, root.path() / "full");
    const auto before = size_of(snapshot.project(), "field");
    need(before > 512 * 1024 - 7800 && before <= 512 * 1024, "The file is not near the limit");
    ProjectEditor editor(snapshot);
    (void)apply_operations(editor, std::vector<Operation>{relocation("field", {}, "alias-open")}, "First alias");
    const auto [next, ids] = commit(editor);
    const auto reopened = load_project(root.path() / "full");
    need(alias_of(reopened) == "alias-open" && reopened.references.size() == 3901, "The split lost a relocation or the alias");
    std::set<std::string> files;
    for (const auto& value : reopened.references) files.insert(value.file);
    need(files.size() == 2 && std::ranges::all_of(files, [&](const auto& file) { return reopened.files.at(file).size() <= 512 * 1024; }),
         "The full file was not split into two");
}

using Rows = std::vector<std::vector<std::string>>;
constexpr auto alias_table = "reference-aliases-v1.csv";
struct Exported {
    ExportSummary summary;
    fs::path package;
    // Whether a file of the package has the text, such as the code of a refusal.
    bool mentions(std::string_view text) const
    {
        for (const auto& entry : fs::recursive_directory_iterator(package))
            if (entry.is_regular_file() && file_text(entry.path()).find(text) != std::string::npos) return true;
        return false;
    }
    Rows rows(const std::string& file) const { return parse_csv(file_text(package / file)); }
};
Exported exported(const Project& p, const PeImage& image, const fs::path& path, ExportMode mode, std::optional<StableId> module = {})
{
    ExportOptions options;
    options.mode = mode;
    const auto package = path.string() + "-package";
    const auto snapshot = saved(p, path);
    return {module ? export_module(snapshot, image, *module, package, {}, nullptr, options)
                   : export_project(snapshot, image, package, std::nullopt, nullptr, options), package};
}
constexpr std::array modes{ExportMode::Physical, ExportMode::Unfolded};
std::string mode_name(ExportMode mode) { return mode == ExportMode::Physical ? "physical" : "unfolded"; }

TEST_CASE(export_writes_the_alias_as_an_undefined_external)
{
    test::TempDir root("reference-alias-export");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const Rows expected{{"unit", "relocation", "reference", "symbol", "alias", "name", "default_symbol", "default_name"},
                        {"unit", "field", "field", "alias:alias-open", "alias-open", "_open", "external", "__open"}};
    for (const auto mode : modes) {
        const auto name = mode_name(mode);
        auto p = open_project(fixture);
        const auto plain = exported(p, image, root.path() / (name + "-plain"), mode);
        need(!fs::exists(plain.package / alias_table) && !plain.mentions("reference_alias_version"), "A package without aliases has their table");
        reference(p).alias_id = "alias-open";
        const auto with = exported(p, image, root.path() / name, mode);
        need(with.summary.blocked == 0 && with.rows(alias_table) == expected, "The alias row is wrong");
        need(file_text(with.package / "export.toml").find("reference_alias_version = 1\n") != std::string::npos, "The key is missing");
        const auto package = d::load_package(with.package);
        const auto& object = package.object("unit");
        const auto named = [&](std::string_view symbol) {
            return std::ranges::find_if(object.symbols(), [&](const auto& s) { return s.name == symbol; });
        };
        const auto raw = named("_open");
        need(raw != object.symbols().end() && raw->storage_class == 2 && raw->location == d::Location::Undefined && raw->value == 0 && !raw->weak
                 && named("__open") == object.symbols().end(), "The object does not refer to the alias as an undefined external");
        const auto& symbol = package.select("unit", "alias:alias-open", true);
        need(symbol.canonical_symbol == "external" && symbol.rva == 0x2000u, "The alias symbol lost its default");
        // Only the symbol's name differs from the object without the alias.
        const auto before = plain.rows("relocations.csv"), after = with.rows("relocations.csv");
        need(before.size() == 2 && after.size() == 2, "Another number of relocations");
        for (std::size_t n = 0; n < before[1].size(); ++n)
            need(before[1][n] == after[1][n] || before[0][n] == "target_symbol" || before[0][n] == "object_sha256"
                     || before[0][n] == "target_symbol_index", "The alias changed the relocation's " + before[0][n]);
        reference(p).state = ReferenceState::Rejected;
        const auto rejected = exported(p, image, root.path() / (name + "-rejected"), mode);
        need(rejected.summary.blocked == 0 && !fs::exists(rejected.package / alias_table), "Export wrote the alias of a struck-out relocation");
    }
}

// Records with one name share a symbol, and the default's own symbol stays when another relocation uses it.
TEST_CASE(records_with_one_name_share_a_symbol)
{
    test::TempDir root("reference-alias-shared");
    testing::DiffFixture fixture(root, true);
    auto bytes = file_text(fixture.image_path);
    const std::string load{"\xa1\x00\x20\x40\x00", 5};
    bytes.replace(0x200, 15, load + load + load);
    write(fixture.image_path, bytes);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    p.image.sha256 = image.sha256();
    p.contributions[0].size = 15;
    p.symbols[0].size = 15;
    library_module(p, "again");
    alias(p, "alias-again", "oldnames-again", "_open", "external");
    p.references.push_back({"second", "code", Rva{0x1006}, RelocationKind::Dir32, "external", 0, Rva{0x2000}});
    p.references.push_back({"third", "code", Rva{0x100b}, RelocationKind::Dir32, "external", 0, Rva{0x2000}});
    reference(p).alias_id = "alias-open";
    reference(p, "second").alias_id = "alias-again";
    for (const auto mode : modes) {
        const auto result = exported(p, image, root.path() / mode_name(mode), mode);
        need(result.summary.blocked == 0, "Export refused two records with one name");
        const auto rows = result.rows(alias_table);
        need(rows.size() == 3 && rows[1][3] == "alias:alias-again" && rows[2][3] == rows[1][3] && rows[1][4] == "alias-open"
                 && rows[2][4] == "alias-again", "The records do not share the symbol with the lowest record ID");
        const auto package = d::load_package(result.package);
        need(std::ranges::count(package.object("unit").symbols(), "_open", &d::Symbol::name) == 1
                 && std::ranges::count(package.object("unit").symbols(), "__open", &d::Symbol::name) == 1, "The object has other symbols");
    }
}

TEST_CASE(export_refuses_an_alias_name_with_another_definition)
{
    test::TempDir root("reference-alias-names");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    reference(p).alias_id = "alias-open";
    auto defined = p;
    defined.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    defined.contributions.push_back({"other-code", "other", defined.contributions[0].section_id, Rva{0x1100}, 4, SectionKind::Code, 1});
    defined.symbols.push_back({"definition", "_open", {}, "other-code", Rva{0x1100}, SymbolBinding::External, SymbolKind::Function, 4});
    auto local = defined;
    local.symbols.back().binding = SymbolBinding::Local;
    auto own = p;
    own.symbols.push_back({"own", "_open", {}, "code", Rva{0x1005}, SymbolBinding::Local, SymbolKind::Function, 1});
    auto absolute = p;
    absolute.required_features["absolute-references"] = 1;
    absolute.symbols.push_back({"fixed", "_open", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    absolute.symbols.back().absolute_value = 0;
    auto absolute_module = absolute;
    absolute_module.symbols.back().absolute_module_id = "unit";
    for (const auto mode : modes) {
        const auto blocked = [&](const Project& project, const std::string& name, bool expected, std::optional<StableId> module = {}) {
            const auto result = exported(project, image, root.path() / (name + "-" + mode_name(mode)), mode, module);
            need((result.summary.blocked != 0) == expected && result.mentions("reference-alias-name") == expected, "Export of the case " + name);
        };
        blocked(defined, "other-object", true);
        // The link of a partial export takes the name from elsewhere, so only written objects count.
        blocked(defined, "one-module", false, "unit");
        blocked(local, "local-elsewhere", false);
        blocked(own, "local-here", true);
        blocked(absolute, "absolute", false);
        blocked(absolute_module, "absolute-module", true);
    }
}

TEST_CASE(export_refuses_an_alias_that_a_weak_reference_overrides)
{
    test::TempDir root("reference-alias-conflict");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    alias(p, "own", "unit", "_own", "external");
    records(p).push_back({"use", "weak-reference-v1", "field", "oldnames", "2",
                          R"({"version":1,"declaration":"own","context":"canonical","source":"","addend":0})"});
    need(exported(p, image, root.path() / "weak", ExportMode::Physical).summary.blocked == 0, "The weak reference alone does not export");
    reference(p).alias_id = "alias-open";
    for (const auto mode : modes) {
        const auto result = exported(p, image, root.path() / mode_name(mode), mode);
        need(result.summary.blocked == 1 && result.mentions("reference-alias-conflict"), "Export wrote one of two different names");
    }
}

// Every copy of a folded function refers to the alias, as each object of the original did. A fold choice for the same
// relocation decides the name itself, so both together are refused.
TEST_CASE(folded_copies_write_the_alias)
{
    test::TempDir root("reference-alias-folds");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    p.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    // The target is folded too, so that a choice for it is possible.
    const auto section = std::ranges::find(p.sections, 0x2000u, [](const auto& s) { return s.start.value; });
    p.contributions.push_back({"data", "unit", section->id, Rva{0x2000}, 6, SectionKind::ReadOnlyData, 4});
    auto& target = *std::ranges::find(p.symbols, "external", &ProjectSymbol::id);
    target.contribution_id = "data";
    records(p).push_back({"proof", "fold-correspondence", "entry", "oldnames", "3", "Synthetic declarations"});
    p.comparison_units = {{"unit-a", "unit", "A", "a.obj", "src/a.cpp", {}, "oldnames:3"}, {"unit-b", "other", "B", "b.obj", "src/b.cpp", {}, "oldnames:3"}};
    p.fold_groups = {{"callers", "entry", "code", Rva{0x1000}, 6, "proof", "oldnames:3", {}}};
    const auto member = [&](const std::string& unit) {
        p.fold_members.push_back({"member-" + unit, "callers", "decl:" + unit, "_Caller_" + unit, {}, SymbolBinding::External, 6,
                                  NameEvidence::Documented, DeclarationStatus::Reviewed, "proof", "oldnames:3"});
        p.fold_emissions.push_back({"copy-" + unit, "member-" + unit, "unit-" + unit, {}, true, true, "oldnames:3"});
    };
    member("a");
    member("b");
    reference(p).alias_id = "alias-open";
    verify_fold(p, image, "callers", preview_fold_verification(p, image, "callers").dependency_digest);
    const auto result = exported(p, image, root.path() / "unfolded", ExportMode::Unfolded);
    const Rows expected{{"unit", "relocation", "reference", "symbol", "alias", "name", "default_symbol", "default_name"},
                        {"unit-a", "copy:copy-a:field", "field", "alias:alias-open", "alias-open", "_open", "external", "__open"},
                        {"unit-b", "copy:copy-b:field", "field", "alias:alias-open", "alias-open", "_open", "external", "__open"}};
    need(result.summary.blocked == 0 && result.rows(alias_table) == expected, "The copies have other alias rows");
    const auto package = d::load_package(result.package);
    for (const auto unit : {"unit-a", "unit-b"})
        need(std::ranges::count(package.object(unit).symbols(), "_open", &d::Symbol::name) == 1, std::string("The object of ") + unit);
    // Without an emission the copy is not written, and the alias is not used there.
    auto disabled = p;
    disabled.fold_emissions[1].enabled = false;
    invalidate_fold_verification(disabled);
    verify_fold(disabled, image, "callers", preview_fold_verification(disabled, image, "callers").dependency_digest);
    const auto one = exported(disabled, image, root.path() / "one-copy", ExportMode::Unfolded);
    need(one.rows(alias_table).size() == 2, "A copy that is not written has an alias row");
}

TEST_CASE(the_package_reader_checks_each_alias)
{
    test::TempDir root("reference-alias-package");
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    const auto plain = exported(p, image, root.path() / "plain", ExportMode::Unfolded).package;
    reference(p).alias_id = "alias-open";
    const auto good = exported(p, image, root.path() / "good", ExportMode::Unfolded).package;
    const auto changed = [&](const std::string& what, const std::function<void(const fs::path&)>& change, bool accepted = false,
                             std::optional<fs::path> from = {}) {
        const auto copy = root.path() / "changed";
        fs::remove_all(copy);
        fs::copy(from.value_or(good), copy, fs::copy_options::recursive);
        change(copy);
        std::map<std::string, std::string> files;
        for (const auto& entry : fs::recursive_directory_iterator(copy))
            if (entry.is_regular_file()) files.emplace(fs::relative(entry.path(), copy).generic_string(), file_text(entry.path()));
        update_export_id(files);
        write(copy / "export.toml", files.at("export.toml"));
        bool loaded = true;
        try { (void)d::load_package(copy); } catch (const std::exception&) { loaded = false; }
        need(loaded == accepted, "The package reader and " + what);
    };
    const auto table = [](const std::string& file, const std::function<void(Rows&)>& change) {
        return [=](const fs::path& package) {
            auto all = parse_csv(file_text(package / file));
            const auto header = all.front();
            all.erase(all.begin());
            change(all);
            write(package / file, write_csv(header, all));
        };
    };
    const auto manifest = [](const std::string& from, const std::string& to) {
        return [=](const fs::path& package) {
            auto text = file_text(package / "export.toml");
            const auto at = text.find(from);
            need(at != std::string::npos, "The manifest has no " + from);
            write(package / "export.toml", text.replace(at, from.size(), to));
        };
    };
    const std::string key = "reference_alias_version = 1\n";
    changed("an unchanged copy", [](const fs::path&) {}, true);
    changed("a missing row", table(alias_table, [](Rows& all) { all.clear(); }));
    changed("a repeated row", table(alias_table, [](Rows& all) { all.push_back(all.front()); }));
    for (const auto& [column, value] : {std::pair{0, "nobody"}, std::pair{1, "other"}, std::pair{2, "other"}, std::pair{3, "entry"},
                                        std::pair{4, ""}, std::pair{5, "_other"}, std::pair{5, "__open"}, std::pair{6, "entry"}, std::pair{7, ""}})
        changed("another value in column " + std::to_string(column),
                table(alias_table, [=](Rows& all) { all[0][static_cast<std::size_t>(column)] = value; }));
    changed("no key", manifest(key, ""));
    changed("a newer key", manifest(key, "reference_alias_version = 2\n"));
    changed("a key without a table", [&](const fs::path& package) { fs::remove(package / alias_table); });
    changed("neither key nor table", [&](const fs::path& package) {
        fs::remove(package / alias_table);
        manifest(key, "")(package);
    });
    changed("a table in a package without aliases", [&](const fs::path& package) {
        fs::copy_file(good / alias_table, package / alias_table);
        auto text = file_text(package / "export.toml");
        write(package / "export.toml", text.insert(text.rfind("export_id = "), key));
    }, false, plain);
}

TEST_CASE(check_warns_where_the_mapping_defines_the_alias_name)
{
    test::TempDir root("reference-alias-check");
    testing::DiffFixture fixture(root, true);
    auto p = open_project(fixture);
    reference(p).alias_id = "alias-open";
    const auto warnings = [](const Project& project, std::string_view module = {}) {
        Ids found;
        for (const auto& d : check_project(project, module))
            if (d.code == "reference-alias-defined") found.push_back(d.entity_id + "/" + d.module_id);
        return found;
    };
    const Ids field{"field/unit"};
    need(warnings(p).empty(), "A warning without a definition");
    auto defined = p;
    defined.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    defined.contributions.push_back({"data", "other", defined.contributions[0].section_id, Rva{0x1100}, 4, SectionKind::Code, 1});
    defined.symbols.push_back({"definition", "_open", {}, "data", Rva{0x1100}, SymbolBinding::External, SymbolKind::Data});
    need(warnings(defined) == field && warnings(defined, "unit") == field && warnings(defined, "other").empty(),
         "A definition of the alias's name gave other warnings");
    auto harmless = defined;
    harmless.symbols.back().binding = SymbolBinding::Local;
    need(warnings(harmless).empty(), "A local symbol of another object gave a warning");
    harmless = defined;
    reference(harmless).state = ReferenceState::Rejected;
    need(warnings(harmless).empty(), "A struck out relocation gave a warning");
    auto absolute = p;
    absolute.required_features["absolute-references"] = 1;
    absolute.symbols.push_back({"fixed", "_open", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    absolute.symbols.back().absolute_value = 0;
    need(warnings(absolute).empty(), "An absolute symbol without a module gave a warning");
    absolute.symbols.back().absolute_module_id = "unit";
    need(warnings(absolute) == field, "An absolute definition gave no warning");
    // The check of a module shows the stored messages of the alias records that its relocations use.
    auto noted = p;
    noted.diagnostics.push_back({Severity::Warning, "note", "alias-open", {}, "About the alias record"});
    const auto shown = [](const Project& project) {
        return std::ranges::any_of(check_project(project, "unit"), [](const Diagnostic& d) { return d.code == "note"; });
    };
    need(shown(noted), "The module's check leaves out the alias record");
    reference(noted).alias_id.clear();
    need(!shown(noted), "The module's check shows an alias record that nothing uses");
}

TEST_CASE(saved_results_depend_on_the_alias)
{
    test::TempDir root("reference-alias-keys");
    testing::DiffFixture fixture(root, true);
    const auto digests = [&](const std::string& name, const StableId& alias_id) {
        auto p = open_project(fixture);
        reference(p).alias_id = alias_id;
        save_project_new(p, root.path() / name);
        const auto model = load_project_read_view(root.path() / name);
        return std::array{d::image_mapping_revision_digest(model), d::image_comparison_revision_digest(model, false),
                          detail::names_mapping_guard(model)};
    };
    const auto without = digests("plain", {}), with = digests("set", "alias-open");
    need(without[0] != with[0] && without[1] != with[1] && without[2] != with[2], "A saved result does not depend on the alias");
}

std::string code_text(const d::Result& result, bool original)
{
    std::string text;
    for (const auto& row : result.rows)
        if (const auto& line = original ? row.target : row.base; line)
            for (const auto& token : line->tokens) text += token.text;
    return text;
}
// The original side shows the recorded alias as the rebuilt side does. Every measure stays as it is without the alias.
TEST_CASE(comparisons_show_the_alias_and_keep_their_scores)
{
    test::TempDir root("reference-alias-display");
    testing::DiffFixture fixture(root, true);
    // A second load, so that rows can shift. The object has an instruction more, or another name.
    auto bytes = file_text(fixture.image_path);
    const std::string load{"\xa1\x00\x20\x40\x00", 5};
    bytes.replace(0x200, 11, load + load + "\xc3");
    write(fixture.image_path, bytes);
    const auto image = load_pe(fixture.image_path);
    auto p = open_project(fixture);
    p.image.sha256 = image.sha256();
    p.contributions[0].size = 11;
    p.symbols[0].size = 11;
    p.references.push_back({"second", "code", Rva{0x1006}, RelocationKind::Dir32, "external", 0, Rva{0x2000}});
    const auto model_of = [&](const std::string& name) {
        save_project_new(p, root.path() / name);
        return load_project_read_view(root.path() / name);
    };
    const auto capture = [&](const ProjectReadView& model) {
        const Listing listing(model, &image);
        return d::project_symbol_input(model, image, listing, "entry", {}, nullptr, true);
    };
    const auto before_model = model_of("before");
    const auto before = capture(before_model);
    reference(p).alias_id = "alias-open";
    const auto after = capture(model_of("after"));
    need(before.references.size() == 2 && after.references.size() == 2 && after.references[0].recorded_alias == "_open"
             && after.references[1].recorded_alias.empty() && before.references[0].recorded_alias.empty(), "The captured alias is wrong");
    need(after.references[0].target_name == "__open" && after.references[0].native_target == "external", "The alias replaced the target");
    const auto object = [&](const std::string& name, const std::string& code, std::vector<std::uint64_t> fields) {
        Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{}};
        std::vector<std::byte> body;
        for (const char c : code) body.push_back(static_cast<std::byte>(c));
        std::vector<Relocation> relocations;
        for (const auto at : fields) relocations.push_back({"field-" + std::to_string(at), "text", at, RelocationKind::Dir32, "target", 0});
        section.storage = InitializedData{std::move(body)};
        return emit_coff(ExportPlan({section}, {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, code.size()},
                                                {"target", name, SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}}},
                                   std::move(relocations))).bytes;
    };
    const std::string zero{"\xa1\x00\x00\x00\x00", 5}, other{"\xb8\x01\x00\x00\x00", 5};
    struct Variant { std::string name, code; std::vector<std::uint64_t> fields; };
    const std::vector<Variant> variants{{"_open", zero + zero + "\xc3", {1, 6}}, {"__open", zero + zero + "\xc3", {1, 6}},
                                        {"_open", other + zero + zero + "\xc3", {6, 11}}, {"_elsewhere", zero + zero + "\xc3", {1, 6}},
                                        {"__open", zero + "\xc3", {1}}, {"_open", other + "\xc3", {}}};
    for (const auto& variant : variants) {
        const auto file = root.path() / "variant.obj";
        const auto data = object(variant.name, variant.code, variant.fields);
        write(file, std::string(reinterpret_cast<const char*>(data.data()), data.size()));
        const auto rebuilt = d::load_coff(file);
        const auto index = d::select_base_symbol(rebuilt, before_model, before);
        auto base = d::read_paired_rebuilt_symbol(rebuilt, index, before);
        d::resolve_reference_addresses(base, before_model);
        const auto plain = d::compare(before, base), shown = d::compare(after, base);
        const auto same = [&](std::string_view what, bool equal) { need(equal, "The alias changed " + std::string(what) + " against " + variant.name); };
        same("the scores", plain.strict_percent == shown.strict_percent && plain.code_only_percent == shown.code_only_percent
                               && plain.penalty == shown.penalty && plain.maximum_penalty == shown.maximum_penalty);
        same("the counts", plain.name_differences == shown.name_differences && plain.instruction_differences == shown.instruction_differences
                               && plain.equal_bytes == shown.equal_bytes && plain.name_operands.size() == shown.name_operands.size());
        same("the rows", std::ranges::equal(plain.rows, shown.rows, [](const auto& a, const auto& b) {
            return a.change == b.change && a.target.has_value() == b.target.has_value() && a.base.has_value() == b.base.has_value()
                && (!a.target || a.target->offset == b.target->offset) && (!a.base || a.base->offset == b.base->offset);
        }));
        const auto text = code_text(shown, true), old = code_text(plain, true);
        need(old.find("_open {alias of") == old.npos && text.find("_open {alias of __open}") != text.npos
                 && text.find("{alias of", text.find("{alias of") + 1) == text.npos, "The original side reads " + text);
        need(code_text(shown, false) == code_text(plain, false), "The alias changed your side");
    }
}
} // namespace
int main(int argc, char** argv) { return ::diffzilla::test::run(argc, argv); }
