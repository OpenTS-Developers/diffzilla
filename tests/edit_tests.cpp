#include "diffzilla/edit.hpp"
#include "diffzilla/task.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <numeric>
#include <random>
#include <type_traits>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

static_assert(std::is_same_v<decltype(std::declval<ProjectEditor&>().draft()), const Project&>);
static_assert(std::is_same_v<decltype(std::declval<ProjectEditor&>().base()), const ProjectSnapshot&>);

using ::diffzilla::test::require;

template<class Function> void rejects(Function function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError&) { return; }
    throw std::runtime_error("Expected editor validation rejection");
}

template<class T> T& record(std::vector<T>& records, std::string_view id)
{
    const auto found = std::ranges::find(records, id, &T::id);
    if (found == records.end()) throw std::runtime_error("Missing test entity");
    return *found;
}

template<class T> const T& record(const std::vector<T>& records, std::string_view id)
{
    const auto found = std::ranges::find(records, id, &T::id);
    if (found == records.end()) throw std::runtime_error("Missing test entity");
    return *found;
}

template<class T> std::vector<std::string> ids(const std::vector<T>& records)
{
    std::vector<std::string> result;
    for (const auto& value : records) result.push_back(value.id);
    return result;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            const auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-edit-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = candidate; return; }
        }
        throw std::runtime_error("Cannot create editor test directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    std::filesystem::path path;
};

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Synthetic edit project";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.sections = {{"section", ".data", Rva{0x1000}, 0x3000}, {"section-tail", ".tail", Rva{0x3000}, 0x4000}};
    p.modules = {{"module", "main", "main.obj", "modules/main.toml"},
                 {"neighbor", "neighbor", "neighbor.obj", "modules/neighbor.toml"}};
    p.contributions = {{"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
                       {"right", "module", "section", Rva{0x1020}, 0x20, SectionKind::Data, 4}};
    p.symbols = {{"symbol-left", "_left", {}, "left", Rva{0x1000}},
                 {"symbol-right", "_right", {}, "right", Rva{0x1020}}};
    p.references = {{"reference", "right", Rva{0x1020}, RelocationKind::Dir32, "symbol-left", 0,
                    Rva{0x1000}, ReferenceState::Accepted}};
    p.types = {{"type", "Opaque", 8, 4, "types/shared.toml"}};
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "fixture.json", std::string(64, 'b'), "1"}}},
        {"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
            {{"alias", "symbol-left", "old_left", "source", "1"}}}
    };
    return p;
}

ProjectSnapshot saved(const Project& project, const std::filesystem::path& path)
{
    save_project_new(project, path);
    return load_project_snapshot(path);
}

struct Session {
    TemporaryDirectory directory;
    ProjectSnapshot original;
    ProjectEditor editor;
    Session() : original(saved(fixture(), directory.path / "base")), editor(original) {}
};

void persisted_equal(const Project& draft, const ProjectSnapshot& expected, const std::filesystem::path& path)
{
    const auto reopened = saved(draft, path);
    require(reopened.project().files == expected.project().files, "Undo did not restore complete persisted record values");
    require(reopened.project().digest == expected.project().digest, "Undo did not restore snapshot content identity");
}

void immutable_origin_ownership()
{
    Session session;
    auto& editor = session.editor;
    const auto* original = &session.original.project().files.at("project.toml");
    const auto retained = editor.retain_draft();
    require(&retained->files.at("project.toml") == original, "Editor construction copied loaded origin bytes");
    require(editor.apply("Rename project", [](Project& p) { p.name += " changed"; }), "Rename did not change draft");
    require(&editor.draft().files.at("project.toml") == original && retained->name != editor.draft().name,
            "Edit lost shared origin or changed a retained revision");
    require(editor.undo() && &editor.draft().files.at("project.toml") == original, "Undo copied or replaced origin");
    require(editor.redo() && &editor.draft().files.at("project.toml") == original, "Redo copied or replaced origin");
    const auto before_save = editor.retain_draft();
    const auto changes = editor.prepare_save("Save origin ownership");
    const auto commit = commit_project_changes(editor.base(), changes);
    editor.mark_saved(commit.snapshot);
    const auto* saved = &commit.snapshot.project().files.at("project.toml");
    require(saved != original && &editor.draft().files.at("project.toml") == saved,
            "Save did not share the new origin with its adopted draft");
    require(&before_save->files.at("project.toml") == original && &retained->files.at("project.toml") == original,
            "Save changed earlier retained origin storage");
    require(editor.undo() && &editor.draft().files.at("project.toml") == saved,
            "Undo across Save reverted loaded origin bookkeeping");
}

void grouped_reassignment()
{
    Session session;
    auto& editor = session.editor;
    require(editor.apply("Merge neighboring allocations", [&](Project& p) {
        std::erase_if(p.contributions, [](const auto& c) { return c.id == "right"; });
        rejects([&] { validate_structure(p); });
        record(p.contributions, "left").size = 0x40;
        record(p.symbols, "symbol-right").contribution_id = "left";
        record(p.references, "reference").contribution_id = "left";
    }), "Coherent group was treated as a no-op");
    require(editor.draft().contributions.size() == 1, "Group retained retired allocation");
    require(record(editor.draft().symbols, "symbol-right").rva == Rva{0x1020}, "Reassignment changed stable symbol address");
    require(ids(editor.draft().symbols) == ids(session.original.project().symbols), "Reassignment changed symbol identities");
    require(editor.undo_labels() == std::vector<std::string>{"Merge neighboring allocations"}, "Group split into several undo steps");
    require(editor.undo(), "Grouped undo unavailable");
    require(ids(editor.draft().contributions) == ids(session.original.project().contributions), "Undo lost allocation order");
    require(record(editor.draft().symbols, "symbol-right").contribution_id == "right", "Undo kept changed symbol owner");
    persisted_equal(editor.draft(), session.original, session.directory.path / "undone");
    require(editor.redo() && editor.draft().contributions.size() == 1, "Grouped redo failed");
    require(record(editor.draft().references, "reference").contribution_id == "left", "Redo omitted reference owner");
    require(session.original.project().contributions.size() == 2, "Editor mutated immutable base");
}

void failed_group_is_atomic()
{
    Session session;
    auto& editor = session.editor;
    editor.apply("Rename project", [](Project& p) { p.name = "renamed"; });
    editor.undo();
    const auto labels = editor.redo_labels();
    bool threw = false;
    try {
        editor.apply("Throw halfway", [](Project& p) {
            p.name = "partial";
            throw std::runtime_error("callback failed");
        });
    } catch (const std::runtime_error& error) { threw = std::string_view(error.what()) == "callback failed"; }
    require(threw, "Callback exception was swallowed");
    rejects([&] { editor.apply("Invalid final group", [](Project& p) { p.symbols[0].contribution_id = "missing"; }); });
    rejects([&] { editor.apply("", [](Project&) {}); });
    rejects([&] { editor.apply("Missing callback", {}); });
    rejects([&] { editor.apply("Nested operation", [&](Project& p) { p.name = "partial"; editor.undo(); }); });
    require(editor.draft().name == session.original.project().name, "Failed callback published partial values");
    require(!editor.can_undo() && editor.redo_labels() == labels, "Failure changed undo/redo history");
    require(!editor.apply("No change", [](Project&) {}), "No-op made an undo step");
    require(editor.redo_labels() == labels, "No-op invalidated redo");
    persisted_equal(editor.draft(), session.original, session.directory.path / "unchanged");
}

void branch_and_reset()
{
    Session session;
    auto& editor = session.editor;
    editor.apply("First", [](Project& p) { p.name = "first"; });
    editor.apply("Second", [](Project& p) { p.name = "second"; });
    require(editor.undo_labels() == std::vector<std::string>{"First", "Second"}, "Undo labels out of order");
    require(editor.undo() && editor.undo() && !editor.undo(), "Undo stack boundaries failed");
    require(editor.redo_labels() == std::vector<std::string>{"First", "Second"}, "Redo labels out of execution order");
    require(editor.redo() && editor.draft().name == "first", "Redo restored wrong group");
    editor.apply("Branch", [](Project& p) { p.name = "branch"; });
    require(!editor.can_redo() && !editor.redo(), "New edit retained an abandoned redo branch");
    require(editor.undo_labels() == std::vector<std::string>{"First", "Branch"}, "Branch changed earlier history");
    const auto committed = saved(editor.draft(), session.directory.path / "committed");
    editor.reset(committed);
    require(editor.draft().name == "branch" && editor.base().project().digest == committed.project().digest,
            "Reset did not adopt reloaded snapshot");
    require(!editor.can_undo() && !editor.can_redo() && editor.undo_labels().empty() && editor.redo_labels().empty(),
            "Reset kept session history");
}

void immutable_identity()
{
    Session session;
    auto& editor = session.editor;
    const std::vector<std::function<void(Project&)>> attempts{
        [](Project& p) { p.id = "other-project"; },
        [](Project& p) { p.image.id = "other-image"; },
        [](Project& p) { p.image.name = "other.exe"; },
        [](Project& p) { p.image.sha256[0] = 'c'; },
        [](Project& p) { ++p.image.image_base; },
        [](Project& p) { ++p.image.image_size; },
        [](Project& p) { p.root /= "other"; },
        [](Project& p) { auto files = p.files.materialize(); files.begin()->second += "changed"; p.files = files; },
        [](Project& p) { p.digest[0] = 'f'; p.digest += 'f'; },
    };
    for (const auto& change : attempts) rejects([&] { editor.apply("Alter immutable identity", change); });
    require(!editor.can_undo() && !editor.can_redo(), "Rejected immutable edit entered history");
    require(editor.draft().files == session.original.project().files
        && editor.draft().digest == session.original.project().digest
        && editor.draft().root == session.original.project().root, "Rejected edit changed snapshot bookkeeping");
}

void record_families_and_order()
{
    Session session;
    auto& editor = session.editor;
    const auto before_sections = ids(editor.draft().sections);
    const auto before_modules = ids(editor.draft().modules);
    const auto before_contributions = ids(editor.draft().contributions);
    const auto before_symbols = ids(editor.draft().symbols);
    const auto old_reference_file = editor.draft().references[0].file;
    const auto old_reference_line = editor.draft().references[0].line;
    editor.apply("Update mapping records", [](Project& p) {
        p.name = "Updated project";
        record(p.sections, "section").name = ".renamed";
        record(p.sections, "section").end = 0x2800;
        auto& module = record(p.modules, "module");
        module.name = "renamed module"; module.object_path = "renamed/main.obj"; module.file = "modules/moved.toml";
        auto& contribution = record(p.contributions, "left");
        contribution.module_id = "neighbor"; contribution.rva = Rva{0x1010}; contribution.size = 0x10;
        contribution.kind = SectionKind::ReadOnlyData; contribution.alignment = 8; contribution.comdat = true;
        contribution.provenance = "source:1";
        auto& symbol = record(p.symbols, "symbol-left");
        symbol.name = "_renamed"; symbol.display_name = "Display"; symbol.rva = Rva{0x1010};
        symbol.binding = SymbolBinding::Local; symbol.kind = SymbolKind::Function;
        symbol.size = 7; symbol.type_id = "type"; symbol.catalog_id = "catalog"; symbol.provenance = "source:1";
        auto& reference = p.references[0];
        reference.source = Rva{0x1024}; reference.kind = RelocationKind::Rel32; reference.target_id = "anchor:left";
        reference.addend = -4; reference.observed_target.reset(); reference.state = ReferenceState::Rejected;
        reference.provenance = "source:1"; reference.file = "relocs/manual.csv"; reference.line = 123;
        auto& type = p.types[0];
        type.name = "Renamed type"; type.size = 16; type.alignment = 8; type.bundle = "types/moved.toml";
        std::erase_if(p.extra_tables, [](const auto& table) { return table.path.starts_with("aliases/"); });
        p.extra_tables[0].rows[0][1] = "renamed-source.json";
        p.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",
            {"id", "kind", "entity", "source", "record", "detail"},
            {{"evidence", "note", "symbol-left", "source", "1", "reviewed"}}});
        p.diagnostics.push_back({Severity::Warning, "review", "left", "neighbor", "Allocation still needs review"});
        std::ranges::reverse(p.sections); std::ranges::reverse(p.modules);
        std::ranges::reverse(p.contributions); std::ranges::reverse(p.symbols);
    });
    const auto changed = saved(editor.draft(), session.directory.path / "changed");
    require(editor.undo(), "Record-family undo failed");
    require(ids(editor.draft().sections) == before_sections && ids(editor.draft().modules) == before_modules
        && ids(editor.draft().contributions) == before_contributions && ids(editor.draft().symbols) == before_symbols,
        "Undo did not restore exact vector order");
    require(editor.draft().references[0].file == old_reference_file && editor.draft().references[0].line == old_reference_line,
        "Undo omitted reference record placement fields");
    persisted_equal(editor.draft(), session.original, session.directory.path / "restored");
    require(editor.redo(), "Record-family redo failed");
    require(record(editor.draft().symbols, "symbol-left").id == "symbol-left"
        && editor.draft().types[0].id == "type", "Rename changed stable identities");
    require(editor.draft().references[0].file == "relocs/manual.csv" && editor.draft().references[0].line == 123,
        "Redo omitted changed reference placement fields");
    persisted_equal(editor.draft(), changed, session.directory.path / "redone");
}

ProjectSymbol absolute_symbol()
{
    return {"absolute-symbol", "_absolute", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Data,
            std::nullopt, "", "", "", 0x1234};
}

// The schema and features follow the records: an edit that adds a record needing a feature raises
// both in the same history step, and undo, redo, save and a saved reversal carry them with the record.
void derived_features_follow_records_through_history_and_save()
{
    Session session;
    auto& editor = session.editor;
    const auto retained = editor.retain_draft();
    require(editor.apply("Add an absolute symbol", [](Project& p) { p.symbols.push_back(absolute_symbol()); }),
            "Absolute symbol was discarded as a no-op");
    const std::map<std::string, unsigned> absolute{{"absolute-references", 1}};
    require(editor.draft().schema_version == 3 && editor.draft().required_features == absolute,
            "The edit did not derive the feature");
    require(editor.undo_labels() == std::vector<std::string>{"Add an absolute symbol"},
            "The record and its feature were split across history steps");
    require(retained->schema_version == 1 && retained->required_features.empty(),
            "Feature derivation changed a retained immutable draft");
    const auto upgraded = saved(editor.draft(), session.directory.path / "upgraded");
    require(upgraded.project().required_features == absolute, "Loading did not derive the same feature");
    require(editor.undo() && editor.draft().schema_version == 1 && editor.draft().required_features.empty(),
            "Undo did not restore the prior schema and features");
    persisted_equal(editor.draft(), session.original, session.directory.path / "undone");
    require(editor.redo() && editor.draft().required_features == absolute, "Redo did not restore the feature");
    persisted_equal(editor.draft(), upgraded, session.directory.path / "redone");

    // project.toml may change only to list a new file: it never stores a schema or features.
    const auto stores_format_state = [](const auto& file) {
        return file.path == "project.toml" && file.after
            && (file.after->find("schema_version") != std::string::npos || file.after->find("required_features") != std::string::npos);
    };
    const auto changes = editor.prepare_save("Save the absolute symbol");
    require(!changes.files().empty() && std::ranges::none_of(changes.files(), stores_format_state),
            "A derived feature changed the manifest");
    const auto committed = commit_project_changes(editor.base(), changes);
    require(committed.snapshot.project().schema_version == 3 && committed.snapshot.project().required_features == absolute,
            "Committed records did not derive the feature");
    editor.mark_saved(committed.snapshot);
    require(editor.undo() && editor.is_dirty() && editor.draft().required_features.empty(),
            "Undo across save kept the feature");
    // The symbols file keeps its absolute column, so only the saved reversal below restores every byte.
    const auto undo_save = editor.prepare_save("Undo the absolute symbol");
    require(std::ranges::none_of(undo_save.files(), stores_format_state), "Dropping a derived feature changed the manifest");
    require(editor.redo() && !editor.is_dirty() && editor.draft().required_features == absolute,
            "Redo across save lost the feature or the clean position");

    const auto reverse = reverse_project_changes(changes);
    const auto materialized = materialize_project_changes(committed.snapshot, reverse);
    require(materialized.schema_version == 1 && materialized.required_features.empty(),
            "Saved reversal kept the feature");
    const auto restored = commit_project_changes(committed.snapshot, reverse);
    require(restored.snapshot.project().files == session.original.project().files,
            "Saved reversal did not restore the original bytes");
}

// Nothing stores a feature, so an edit that only claims one changes nothing; removing the last
// record that needs a feature drops it.
void feature_only_edits_are_no_ops_and_accounted()
{
    TemporaryDirectory directory;
    const auto base = saved(fixture(), directory.path / "base");
    ProjectEditor editor(base);
    auto accounting = fixture();
    const auto original_bytes = project_model_bytes(accounting);
    accounting.required_features.emplace("function-owned-switch-storage", 2);
    require(project_model_bytes(accounting) >= original_bytes
            + sizeof(std::pair<const std::string, unsigned>) + 4 * sizeof(void*)
            + accounting.required_features.begin()->first.capacity() + 1,
            "Model accounting omitted required feature node or name storage");
    require(!editor.apply("Claim a feature", [](Project& p) {
        p.schema_version = 3;
        p.required_features.emplace("function-owned-switch-storage", 2);
    }) && !editor.can_undo(), "A feature claim with no record created history");
    require(editor.apply("Add an absolute symbol", [](Project& p) { p.symbols.push_back(absolute_symbol()); }),
            "Absolute symbol was discarded");
    const auto feature_bytes = project_model_bytes(editor.draft());
    require(!editor.apply("Clear features", [](Project& p) { p.required_features.clear(); p.schema_version = 1; }),
            "Clearing a derived feature created history");
    require(project_model_bytes(editor.draft()) == feature_bytes, "A no-op changed model accounting");
    require(editor.apply("Remove the absolute symbol", [](Project& p) { p.symbols.pop_back(); })
                && editor.draft().schema_version == 1 && editor.draft().required_features.empty(),
            "Removing the last absolute record kept its feature");
    require(editor.undo() && editor.draft().required_features.at("absolute-references") == 1,
            "Undo of the removal did not restore the feature");
}

void stored_feature_claims_cannot_be_edited()
{
    Session session;
    auto& editor = session.editor;
    editor.apply("Prepare redo branch", [](Project& p) { p.name = "changed"; });
    editor.undo();
    const auto labels = editor.redo_labels();
    const auto before = editor.retain_draft();
    const std::vector<std::function<void(Project&)>> claims{
        [](Project& p) { p.required_features.emplace("function-owned-switch-storage", 2); },
        [](Project& p) { p.schema_version = 2; p.required_features.emplace("function-owned-switch-storage", 2); },
        [](Project& p) { p.schema_version = 3; p.required_features.emplace("function-owned-switch-storage", 1); },
        [](Project& p) { p.schema_version = 3; p.required_features.emplace("unknown-feature", 2); },
        [](Project& p) { p.schema_version = 4; },
    };
    for (const auto& claim : claims) require(!editor.apply("Feature claim", claim), "A feature claim changed the draft");
    require(editor.retain_draft() == before && editor.draft().schema_version == 1
            && editor.draft().required_features.empty() && !editor.can_undo()
            && editor.redo_labels() == labels, "A feature claim altered draft or history");
    persisted_equal(editor.draft(), session.original, session.directory.path / "unchanged-features");
}

void order_only_and_empty_removal()
{
    Session session;
    auto& editor = session.editor;
    const auto original = ids(editor.draft().symbols);
    editor.apply("Reverse symbols", [](Project& p) { std::ranges::reverse(p.symbols); });
    auto reversed = original; std::ranges::reverse(reversed);
    require(ids(editor.draft().symbols) == reversed, "Order-only edit was discarded");
    require(editor.undo() && ids(editor.draft().symbols) == original, "Order-only undo failed");
    require(editor.redo() && ids(editor.draft().symbols) == reversed, "Order-only redo failed");
    editor.apply("Remove opaque types", [](Project& p) { p.types.clear(); });
    require(editor.draft().types.empty(), "Vector removal failed");
    require(editor.undo() && editor.draft().types.size() == 1 && editor.draft().types[0].id == "type", "Empty-vector undo failed");
    require(editor.redo() && editor.draft().types.empty(), "Empty-vector redo failed");
}

void history_capacity_accounting_and_disposable_editor()
{
    Session session;
    auto& editor = session.editor;
    require(editor.history_bytes() == 0, "Fresh editor has no owned history");
    editor.apply("First capacity delta", [](Project& p) { p.name = std::string(3000, 'a'); });
    const auto first = editor.history_bytes();
    require(first >= 3001, "History strings were omitted");
    editor.apply("Second capacity delta", [](Project& p) { p.name = std::string(3000, 'b'); });
    require(editor.history_bytes() >= first + 6002, "Two-sided history capacities were omitted");
    require(editor.undo() && editor.redo(), "Capacity accounting changed undo/redo");
    ProjectEditor disposable(editor.base(), false);
    disposable.apply("Private preview", [](Project& p) { p.name = "private candidate"; });
    require(disposable.is_dirty() && disposable.history_bytes() == 0 && !disposable.can_undo() && !disposable.can_redo(),
        "Disposable preview retained history");
    editor.reset(editor.base());
    require(editor.history_bytes() == 0 && !editor.is_dirty(), "Reset did not release history charge");
}


void editor_phase_cancellation_preserves_retained_revision()
{
    for (const auto phase : {"editor-copy", "editor-callback", "editor-validation", "editor-proof-invalidation", "editor-difference", "draft-adopting"}) {
        for (const std::size_t completed : {0u, 1u}) {
            if (phase == std::string_view("draft-adopting") && completed == 1) continue;
            Session session; auto& editor = session.editor; const auto retained = editor.retain_draft();
            std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token(); bool observed = false;
            control.progress = [&](const NativeTaskProgress& p) {
                if (p.phase == phase && p.completed == completed) { observed = true; stop.request_stop(); }
            };
            bool cancelled = false;
            try { editor.apply("Cancelled phase", [](Project& p) { p.name = "candidate only"; }, &control); }
            catch (const TaskCancelled&) { cancelled = true; }
            require(observed && cancelled && editor.retain_draft() == retained && retained->name == "Synthetic edit project",
                "Phase cancellation changed or replaced the retained draft");
            require(!editor.is_dirty() && !editor.can_undo() && !editor.can_redo()
                && editor.undo_labels().empty() && editor.redo_labels().empty(),
                "Phase cancellation changed history/clean state");
            require(editor.apply("Retry", [](Project& p) { p.name = "retry"; }) && editor.undo()
                && editor.draft().name == retained->name, "Cancelled phase poisoned a later edit");
        }
    }
}

void exact_sparse_order_oracle()
{
    TemporaryDirectory directory; auto p = fixture(); p.types.clear();
    for (unsigned i = 0; i < 6; ++i) p.types.push_back({"type-" + std::to_string(i), "Opaque " + std::to_string(i), 8, 4, "types/shared.toml"});
    const auto snapshot = saved(p, directory.path / "base"); ProjectEditor editor(snapshot);
    const auto original = editor.draft().types; const auto retained = editor.retain_draft();
    const auto equal = [&](const std::vector<OpaqueType>& expected) {
        require(ids(editor.draft().types) == ids(expected), "Positional history lost exact ID order");
        for (std::size_t i = 0; i < expected.size(); ++i) {
            const auto& a = editor.draft().types[i]; const auto& b = expected[i];
            require(a.name == b.name && a.size == b.size && a.alignment == b.alignment && a.bundle == b.bundle,
                "Positional history lost record values");
        }
    };
    std::vector<unsigned> permutation(6); std::iota(permutation.begin(), permutation.end(), 0u);
    do {
        editor.reset(snapshot); std::vector<OpaqueType> expected;
        for (const auto i : permutation) expected.push_back(original[i]);
        const bool changed = permutation != std::vector<unsigned>{0,1,2,3,4,5};
        require(editor.apply("Permutation", [&](Project& draft) { draft.types = expected; }) == changed,
                "Order-only no-op/adoption disagrees with independent permutation");
        equal(expected);
        if (changed) { require(editor.undo(), "Permutation undo missing"); equal(original); require(editor.redo(), "Permutation redo missing"); equal(expected); }
    } while (std::next_permutation(permutation.begin(), permutation.end()));
    editor.reset(snapshot); std::vector<std::vector<OpaqueType>> states{original}; std::mt19937 random(0x6417u);
    for (unsigned step = 0; step < 96; ++step) {
        auto expected = states.back();
        switch (step % 6) {
        case 0: { const auto position = random() % (expected.size() + 1); expected.insert(expected.begin() + position,
            {"new-type-" + std::to_string(step), "New opaque", 16, 8, "types/shared.toml"}); break; }
        case 1: if (!expected.empty()) expected.erase(expected.begin() + random() % expected.size()); break;
        case 2: if (expected.size() > 1) { auto value = expected.back(); expected.pop_back(); expected.insert(expected.begin() + random() % (expected.size() + 1), value); } break;
        case 3: std::ranges::reverse(expected); break;
        case 4: if (!expected.empty()) expected[random() % expected.size()].name += " changed"; break;
        case 5: if (step % 18 == 5) expected.clear(); else if (expected.size() > 1) std::swap(expected[0], expected[1]); break;
        }
        if (editor.apply("Mixed positional edit", [&](Project& draft) { draft.types = expected; })) states.push_back(expected);
        equal(expected);
    }
    for (std::size_t i = states.size() - 1; i > 0; --i) { require(editor.undo(), "Mixed undo missing"); equal(states[i - 1]); }
    require(!editor.is_dirty() && !editor.can_undo(), "All undos did not recover clean position");
    for (std::size_t i = 1; i < states.size(); ++i) { require(editor.redo(), "Mixed redo missing"); equal(states[i]); }
    require(!editor.can_redo() && ids(retained->types) == ids(original), "Retained revision or redo end changed");
    require(editor.undo(), "Branch undo missing"); const auto branch_base = states[states.size() - 2]; auto branch = branch_base;
    branch.insert(branch.begin(), {"branch-type", "Branch", 8, 4, "types/shared.toml"});
    require(editor.apply("Branch", [&](Project& draft) { draft.types = branch; }) && !editor.can_redo(), "Branch retained old redo");
    equal(branch); require(editor.undo(), "Branch reversal missing"); equal(branch_base); require(editor.redo(), "Branch redo missing"); equal(branch);
}

void positional_reference_history_survives_saved_location_refresh()
{
    Session session; auto& editor = session.editor; const auto original = ids(editor.draft().references);
    editor.apply("Insert reference first", [](Project& p) {
        auto value = p.references.front(); value.id = "reference-added"; value.source = Rva{0x1024};
        p.references.insert(p.references.begin(), std::move(value));
    });
    const auto after = ids(editor.draft().references); const auto retained = editor.retain_draft();
    const auto changes = editor.prepare_save("Save inserted reference"); const auto committed = commit_project_changes(editor.base(), changes);
    editor.mark_saved(committed.snapshot); require(!editor.is_dirty(), "Save did not mark positional edit clean");
    require(editor.undo() && editor.is_dirty() && ids(editor.draft().references) == original, "Saved positional undo lost order/clean state");
    require(editor.redo() && !editor.is_dirty() && ids(editor.draft().references) == after, "Saved positional redo lost order/clean state");
    require(ids(retained->references) == after, "Save/history mutated retained reference revision");
}

void small_order_history_is_independent_of_table_population()
{
    const auto charge = [](unsigned count, bool swapping) {
        TemporaryDirectory directory; auto p = fixture(); p.types.clear();
        for (unsigned i = 0; i < count; ++i) {
            auto id = std::to_string(i); id.insert(id.begin(), 8 - id.size(), '0');
            p.types.push_back({"type-" + id, "Opaque " + id, 8, 4, "types/shared.toml"});
        }
        const auto snapshot = saved(p, directory.path / "base"); ProjectEditor editor(snapshot); const auto before = ids(editor.draft().types);
        editor.apply(swapping ? "Swap adjacent" : "Insert one", [&](Project& draft) {
            const auto at = draft.types.size() / 2;
            if (swapping) std::swap(draft.types[at], draft.types[at + 1]);
            else draft.types.insert(draft.types.begin() + at, {"type-added-fixed", "Opaque added", 8, 4, "types/shared.toml"});
        });
        const auto after = ids(editor.draft().types); const auto bytes = editor.history_bytes();
        require(editor.undo() && ids(editor.draft().types) == before && editor.redo() && ids(editor.draft().types) == after,
                "Sparse history accounting changed undo/redo");
        return bytes;
    };
    for (const bool swap : {false, true}) {
        const auto small = charge(64, swap), large = charge(2048, swap);
        std::cout << "Order history " << (swap ? "swap" : "insert") << ": " << small << " / " << large << " bytes\n";
        require(small == large && large < 16384, "Single-record order history grows with unrelated table population");
    }
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"immutable_origin_ownership", immutable_origin_ownership},
        {"grouped_reassignment", grouped_reassignment},
        {"failed_group_is_atomic", failed_group_is_atomic},
        {"branch_and_reset", branch_and_reset},
        {"immutable_identity", immutable_identity},
        {"record_families_and_order", record_families_and_order},
        {"derived_features_follow_records_through_history_and_save", derived_features_follow_records_through_history_and_save},
        {"feature_only_edits_are_no_ops_and_accounted", feature_only_edits_are_no_ops_and_accounted},
        {"stored_feature_claims_cannot_be_edited", stored_feature_claims_cannot_be_edited},
        {"order_only_and_empty_removal", order_only_and_empty_removal},
        {"history_capacity_accounting_and_disposable_editor", history_capacity_accounting_and_disposable_editor},
        {"editor_phase_cancellation_preserves_retained_revision", editor_phase_cancellation_preserves_retained_revision},
        {"exact_sparse_order_oracle", exact_sparse_order_oracle},
        {"positional_reference_history_survives_saved_location_refresh", positional_reference_history_survives_saved_location_refresh},
        {"small_order_history_is_independent_of_table_population", small_order_history_is_independent_of_table_population},
    });
}
