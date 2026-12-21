#include "revision_editor.hpp"
#include "editor_history.hpp"
#include "project_read_access.hpp"
#include "record_edits.hpp"
#include "reference_selection.hpp"
#include "annotation_edits.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/metadata.hpp"
#include "editor_execution.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/replicated.hpp"
#include "replicated_limits.hpp"
#include <cstdlib>
#include "allocation_counter.hpp"
#include "switch_storage_lifecycle_fixture.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <optional>
#include <random>
#include <stop_token>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using detail::RevisionEditor;
using Access = detail::ProjectReadAccess;

using ::diffzilla::test::require;

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-revision-editor-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create revision editor test directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    std::filesystem::path path;
};

Project fixture(std::size_t unrelated = 0)
{
    Project project;
    project.id = "project"; project.name = "Revision editor fixture";
    project.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    project.sections = {{"section", ".data", Rva{0x1000}, 0x3000}};
    project.modules = {{"module", "main", "main.obj", "modules/main.toml"},
                       {"old-module", "old", "old.obj", "modules/old.toml"}};
    project.contributions = {
        {"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
        {"right", "old-module", "section", Rva{0x1020}, 0x20, SectionKind::Data, 4}
    };
    project.symbols = {
        {"symbol-left", "_left", "", "left", Rva{0x1000}, SymbolBinding::External, SymbolKind::Data, 0x20, "type"},
        {"symbol-right", "_right", "", "right", Rva{0x1020}, SymbolBinding::External, SymbolKind::Data, 0x20}
    };
    project.references = {{"reference", "left", Rva{0x1004}, RelocationKind::Dir32,
                           "symbol-right", 0, Rva{0x1020}, ReferenceState::Accepted}};
    project.types = {{"type", "Array", 0x20, 4, "types/shared.toml"}};
    project.diagnostics = {{Severity::Warning, "old-note", "right", "old-module", "Retained fixture note"}};
    for (std::size_t i = 0; i < unrelated; ++i) {
        project.types.push_back({"extra-type-" + std::to_string(i), "Unrelated", 4, 4, "types/shared.toml"});
        project.symbols.push_back({"extra-symbol-" + std::to_string(i), "Extra_" + std::to_string(i), {}, {},
                                   std::nullopt, SymbolBinding::External, SymbolKind::Data});
    }
    return project;
}

std::map<std::string, std::string> files(const ProjectSnapshot& base, const Project& draft)
{
    auto result = base.project().files.materialize();
    const auto changes = prepare_project_changes(base, draft, "Compare revision bytes");
    for (const auto& change : changes.files()) {
        if (change.after) result[change.path] = *change.after;
        else result.erase(change.path);
    }
    return result;
}

std::optional<std::string> refusal(const std::function<void()>& work)
{
    try { work(); return std::nullopt; }
    catch (const ValidationError& error) { return std::string(error.what()); }
}

// The independent oracle is the legacy contiguous ProjectEditor.
struct Pair {
    TemporaryDirectory directory;
    ProjectSnapshot original;
    ProjectEditor oracle;
    RevisionEditor editor;
    explicit Pair(Project project = fixture())
        : original([&] { save_project_new(project, directory.path / "base"); return load_project_snapshot(directory.path / "base"); }()),
          oracle(original), editor(original) {}

    void same(std::string_view step) const
    {
        const auto mine = editor.draft().materialize();
        require(editor.draft().digest() == oracle.base().project().digest
                && files(oracle.base(), mine) == files(oracle.base(), oracle.draft()),
                std::string("Revision bytes differ: ") + std::string(step));
        require(editor.undo_labels() == oracle.undo_labels() && editor.redo_labels() == oracle.redo_labels(),
                std::string("Revision history labels differ: ") + std::string(step));
        require(editor.is_dirty() == oracle.is_dirty() && editor.can_undo() == oracle.can_undo()
                && editor.can_redo() == oracle.can_redo(), std::string("Revision history state differs: ") + std::string(step));
    }
    bool apply(const std::vector<Operation>& operations, std::string label, const PeImage* image = nullptr)
    {
        std::optional<OperationResult> expected, actual;
        const auto legacy = refusal([&] { expected = apply_operations(oracle, operations, label, std::nullopt, image); });
        const auto mine = refusal([&] { actual = editor.apply(operations, label, std::nullopt, image); });
        require(legacy == mine, "Revision refusal differs for " + label + ": " + legacy.value_or("accepted") + " / " + mine.value_or("accepted"));
        if (legacy) { same(label); return false; }
        require(actual->changed == expected->changed && actual->effects.size() == expected->effects.size(),
                "Revision changed/effects differ for " + label);
        for (std::size_t i = 0; i < actual->effects.size(); ++i)
            require(actual->effects[i].created_ids == expected->effects[i].created_ids
                    && actual->effects[i].decided_references == expected->effects[i].decided_references,
                    "Revision effect differs for " + label);
        same(label);
        return actual->changed;
    }
    void replay(std::string_view step)
    {
        require(editor.undo() == oracle.undo(), "Undo availability differs"); same(std::string(step) + " undo");
        require(editor.redo() == oracle.redo(), "Redo availability differs"); same(std::string(step) + " redo");
    }
};

template<class T> bool identical(const ProjectReadView& a, const ProjectReadView& b)
{
    return Access::same_rows(Access::family<T>(a), Access::family<T>(b));
}

bool others_identical_except_references(const ProjectReadView& a, const ProjectReadView& b)
{
    return identical<LogicalSection>(a, b) && identical<Module>(a, b) && identical<Contribution>(a, b)
        && identical<ProjectSymbol>(a, b) && identical<OpaqueType>(a, b) && identical<Diagnostic>(a, b)
        && identical<CsvDocument>(a, b);
}

bool others_identical(const ProjectReadView& a, const ProjectReadView& b)
{
    return identical<LogicalSection>(a, b) && identical<Contribution>(a, b) && identical<ProjectReference>(a, b)
        && identical<OpaqueType>(a, b) && identical<Diagnostic>(a, b) && identical<CsvDocument>(a, b)
        && identical<FoldGroup>(a, b) && identical<FoldMember>(a, b) && identical<ComparisonUnit>(a, b)
        && identical<FoldEmission>(a, b) && identical<FoldReferenceChoice>(a, b);
}

void native_updates_match_the_legacy_editor()
{
    Pair pair;
    const auto initial = pair.editor.draft();
    ModulePatch module; module.name = "Renamed module";
    require(pair.apply({ModuleOperation{"module", EditMode::Update, module}}, "Rename module"), "Module rename did not change");
    const auto after_module = pair.editor.draft();
    require(others_identical(initial, after_module) && identical<ProjectSymbol>(initial, after_module)
            && !identical<Module>(initial, after_module), "Module rename did not keep unrelated family owners");
    SymbolPatch symbol; symbol.name = "_renamed"; symbol.display_name = "Renamed"; symbol.size = std::uint64_t{0x10};
    require(pair.apply({SymbolOperation{"symbol-left", EditMode::Update, symbol}}, "Rename symbol"), "Symbol rename did not change");
    const auto after_symbol = pair.editor.draft();
    require(others_identical(after_module, after_symbol) && identical<Module>(after_module, after_symbol)
            && !identical<ProjectSymbol>(after_module, after_symbol), "Symbol rename did not keep unrelated family owners");
    require(pair.editor.work().native_applies == 2 && pair.editor.work().fallback_applies == 0
            && pair.editor.work().materializations == 0, "Typed updates did not use native tables");

    // Batches, net no-ops, duplicate IDs, clears and owner moves.
    ModulePatch path; path.object_path = "renamed/main.obj";
    SymbolPatch clear; clear.size = ClearField{}; clear.display_name = "";
    pair.apply({ModuleOperation{"module", EditMode::Update, path}, SymbolOperation{"symbol-left", EditMode::Update, clear},
                SymbolOperation{"symbol-left", EditMode::Update, symbol}}, "Mixed batch");
    ModulePatch temporary; temporary.name = "temporary";
    const auto before_noop = pair.editor.draft();
    require(!pair.apply({ModuleOperation{"module", EditMode::Update, temporary}, ModuleOperation{"module", EditMode::Update, module}},
                        "Net no-op"), "Net no-op changed");
    require(Access::same_source(before_noop, pair.editor.draft()), "Net no-op replaced the revision");
    SymbolPatch owner; owner.contribution_id = "right"; owner.rva = Rva{0x1024};
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, owner}}, "Move symbol owner");
    SymbolPatch local; local.binding = SymbolBinding::Local;
    pair.apply({SymbolOperation{"symbol-right", EditMode::Update, local}}, "Strand references");
    pair.replay("native batch");

    // Refusals must match exactly and leave both editors unchanged.
    SymbolPatch empty; empty.name = "";
    SymbolPatch missing_type; missing_type.type_id = "missing";
    SymbolPatch outside; outside.rva = Rva{0x3000};
    ModulePatch duplicate; duplicate.object_path = "old.obj";
    ModulePatch escape; escape.object_path = "../escape.obj";
    ModulePatch newline; newline.name = "a\nb";
    pair.apply({SymbolOperation{"missing", EditMode::Update, symbol}}, "Missing ID");
    pair.apply({SymbolOperation{"", EditMode::Update, symbol}}, "Empty ID");
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, empty}}, "Empty name");
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, missing_type}}, "Missing type");
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, outside}}, "Outside owner");
    pair.apply({ModuleOperation{"module", EditMode::Update, duplicate}}, "Duplicate path");
    pair.apply({ModuleOperation{"module", EditMode::Update, escape}}, "Escaping path");
    pair.apply({ModuleOperation{"module", EditMode::Update, newline}}, "Multiline name");
    pair.apply({ModuleOperation{"module", EditMode::Update, module}, SymbolOperation{"missing", EditMode::Update, symbol}},
               "Partial batch");
    require(refusal([&] { (void)pair.editor.apply(std::vector<Operation>{}, "Empty"); }).has_value(), "Empty batch accepted");
    require(refusal([&] { (void)pair.editor.apply(std::vector<Operation>{ModuleOperation{"module", EditMode::Update, module}},
                                                  "Stale", std::string_view("stale")); }).has_value(), "Stale digest accepted");
    pair.same("refusals");

    // Undo back to the base reuses its table owners for unchanged families.
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Undo chain failed"); pair.same("undo chain"); }
    require(others_identical(initial, pair.editor.draft()), "Undo chain replaced unchanged families");
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Redo chain failed"); pair.same("redo chain"); }
    require(pair.editor.work().fallback_replays == 0, "Replacement replays fell back");
    // Branching clears redo exactly as the legacy editor does.
    require(pair.editor.undo() && pair.oracle.undo(), "Branch undo failed");
    pair.apply({ModuleOperation{"old-module", EditMode::Update, module}}, "Branch");
    require(!pair.editor.can_redo(), "Branch kept redo");
}

void fallback_operations_adopt_only_changed_families()
{
    Pair pair;
    const auto initial = pair.editor.draft();
    TypePatch type; type.name = "Added";
    require(pair.apply({TypeOperation{"added-type", EditMode::Add, type}}, "Add type"), "Type add did not change");
    const auto after_type = pair.editor.draft();
    require(pair.editor.work().fallback_applies == 1 && pair.editor.work().materializations == 0,
            "Contiguous fallback materialized or did not count");
    require(!identical<OpaqueType>(initial, after_type) && identical<ProjectSymbol>(initial, after_type)
            && identical<ProjectReference>(initial, after_type) && identical<Module>(initial, after_type),
            "Fallback did not keep unchanged family owners");
    SymbolPatch rename; rename.name = "_native";
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, rename}}, "Native after fallback");
    pair.apply({RebindOperation{"reference", "symbol-left"}}, "Rebind");
    require(pair.editor.work().materializations == 1, "Fallback after native conversion did not materialize once");
    ReferenceFilter filter; filter.ids = {"reference"};
    pair.apply({DecideOperation{filter, ReferenceState::Rejected}}, "Reject");
    pair.apply({RemoveDiagnosticOperation{"old-note", "right"}}, "Remove diagnostic");
    const auto callback = [](Project& project) { project.name = "Callback name"; };
    const auto expected = refusal([&] { (void)pair.oracle.apply("Callback", callback); });
    const auto actual = refusal([&] { (void)pair.editor.apply("Callback", callback); });
    require(expected == actual, "Callback refusal differs");
    pair.same("callback");
    require(pair.editor.draft().name() == "Callback name", "Header change was not adopted");
    pair.replay("fallback");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Fallback undo failed"); pair.same("fallback undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Fallback redo failed"); pair.same("fallback redo"); }
}

void proof_bearing_projects_use_the_legacy_algorithm()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    for (bool weak : {false,true}) {
    auto project = testing::lifecycle_switch_project(image);
    if (weak) { project.schema_version=3; project.required_features["weak-externals"]=1; }
    Pair pair(std::move(project));
    const auto adoption = testing::lifecycle_switch_adoption(prepare_function_switch_storage_v2(pair.oracle.draft(), image,
        "function", testing::lifecycle_switch_detail(image)));
    pair.apply(adoption, "Adopt v2", &image);
    ModulePatch module; module.name = "Proof renamed";
    SymbolPatch symbol; symbol.name = "_proof_renamed";
    pair.apply({ModuleOperation{"module", EditMode::Update, module}}, "Proof module rename", &image);
    pair.apply({SymbolOperation{"function", EditMode::Update, symbol}}, "Proof symbol rename", &image);
    require(pair.editor.work().native_applies == 0 && pair.editor.work().fallback_applies >= 1,
            "Proof-bearing typed update used the proof-free native path");
    pair.replay("proof");
    }
}

void retained_readers_save_and_reset()
{
    Pair pair;
    ModulePatch module; module.name = "Saved module";
    pair.apply({ModuleOperation{"module", EditMode::Update, module}}, "Before save");
    const auto retained = pair.editor.draft();
    const auto retained_bytes = files(pair.original, retained.materialize());
    const auto oracle_changes = pair.oracle.prepare_save("Save revision");
    const auto draft_digest = detail::draft_content_digest(pair.original, retained);
    require(draft_digest != pair.original.project().digest, "A changed draft kept its base digest");
    const auto changes = pair.editor.prepare_save("Save revision");
    require(changes.after_digest() == draft_digest, "The draft digest differs from the saved digest");
    require(changes.after_digest() == oracle_changes.after_digest() && changes.before_digest() == oracle_changes.before_digest(),
            "Prepared save differs");
    const auto commit = commit_project_changes(pair.original, changes);
    const auto saved = load_project_snapshot(pair.directory.path / "base");
    const auto materialized_before_save = pair.editor.work().materializations;
    pair.editor.mark_saved(saved);
    pair.oracle.mark_saved(saved);
    require(!pair.editor.is_dirty() && pair.editor.draft().digest() == saved.project().digest, "Save state not adopted");
    // Saving keeps table-backed families instead of copying the whole draft.
    require(Access::indexed_storage(pair.editor.draft().modules()) != nullptr
            && pair.editor.work().materializations == materialized_before_save
            && pair.editor.draft().root() == saved.project().root,
            "Save discarded the table-backed draft");
    pair.same("after save");
    SymbolPatch symbol; symbol.name = "_after_save";
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, symbol}}, "After save");
    require(pair.editor.undo() && pair.oracle.undo(), "Undo after save failed");
    pair.same("undo after save");
    require(pair.editor.undo() && pair.oracle.undo(), "Undo across save failed");
    pair.same("undo across save");
    require(pair.editor.redo() && pair.oracle.redo(), "Redo across save failed");
    pair.same("redo across save");
    pair.editor.reset(saved);
    require(files(pair.original, retained.materialize()) == retained_bytes, "Reset changed a retained revision");
    (void)commit;
}

void cancellation_preserves_the_revision()
{
    for (const auto phase : {"editor-copy", "editor-callback", "editor-validation", "editor-proof-invalidation", "editor-difference", "draft-adopting"}) {
        Pair pair;
        const auto retained = pair.editor.draft();
        std::stop_source stop;
        NativeTaskControl control; control.stop_token = stop.get_token();
        bool observed = false;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == phase && progress.completed == 0) { observed = true; stop.request_stop(); }
        };
        SymbolPatch symbol; symbol.name = "_cancelled";
        const std::vector<Operation> operations{SymbolOperation{"symbol-left", EditMode::Update, symbol}};
        bool cancelled = false;
        try { (void)pair.editor.apply(operations, "Cancelled", std::nullopt, nullptr, &control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(observed && cancelled && Access::same_source(retained, pair.editor.draft()) && !pair.editor.can_undo(),
                std::string("Cancellation changed the revision at ") + phase);
        require(pair.editor.apply(operations, "Retry").changed, "Retry after cancellation failed");
    }
}

// Rebinds and decisions replace reference records natively with legacy results.
void reference_replacements_match_legacy_edits()
{
    auto project = fixture();
    project.references.push_back({"pending", "right", Rva{0x1024}, RelocationKind::Dir32, "symbol-left", 4,
                                  std::nullopt, ReferenceState::Unresolved});
    project.references.push_back({"unbound", "left", Rva{0x1010}, RelocationKind::Dir32, "", 0,
                                  std::nullopt, ReferenceState::Unresolved});
    Pair pair(std::move(project));
    const auto initial = pair.editor.draft();
    const auto replace = [&](std::string label, std::vector<ProjectReference> replacements, const std::function<void(Project&)>& legacy) {
        const auto expected = refusal([&] { (void)pair.oracle.apply(label, legacy); });
        const auto actual = refusal([&] { (void)pair.editor.replace_references(label, replacements); });
        require(expected == actual, "Reference replacement refusal differs for " + label + ": "
                + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        pair.same(label);
    };
    const auto assign = [](std::vector<ProjectReference> values) {
        return [values](Project& p) { for (const auto& value : values) *std::ranges::find(p.references, value.id, &ProjectReference::id) = value; };
    };
    const auto decide = [&](std::vector<StableId> ids, ReferenceState state) {
        ReferenceFilter filter; filter.ids = ids;
        std::optional<std::vector<ProjectReference>> replacements;
        const auto computed = refusal([&] { replacements = detail::decided_references(pair.editor.draft(), ids, state); });
        const auto label = std::string("Decide ") + std::to_string(static_cast<int>(state));
        if (computed) {
            const auto expected = refusal([&] { (void)pair.oracle.apply(label, [&](Project& p) { (void)decide_references(p, filter, state); }); });
            require(expected == computed, "Decision refusal differs: " + expected.value_or("accepted") + " / " + *computed);
            pair.same("refused decision");
            return;
        }
        replace(label, *replacements, [&](Project& p) { (void)decide_references(p, filter, state); });
    };
    const auto rebound = rebind_project_reference(pair.oracle.draft(), "reference", "symbol-left");
    replace("Rebind", {rebound}, assign({rebound}));
    const auto after_rebind = pair.editor.draft();
    require(others_identical_except_references(initial, after_rebind) && !identical<ProjectReference>(initial, after_rebind),
            "Rebind did not keep unrelated family owners");
    decide({"pending"}, ReferenceState::Accepted);
    decide({"pending", "reference", "pending"}, ReferenceState::Rejected);
    decide({"missing"}, ReferenceState::Rejected);
    decide({"unbound"}, ReferenceState::Accepted);
    decide({"reference"}, ReferenceState::Rejected);
    auto invalid = rebound; invalid.target_id = "no-such-symbol";
    replace("Invalid target", {invalid}, assign({invalid}));
    auto anchored = rebound; anchored.target_id = "anchor:right";
    replace("Anchor target", {anchored}, assign({anchored}));
    require(pair.editor.work().fallback_applies == 0, "Proof-free reference replacements fell back");
    pair.replay("references");

    // Inserting a row shifts later CSV lines; Save then refreshes native rows in place.
    const auto insert = [](Project& p) {
        p.references.insert(p.references.begin(), {"inserted", "left", Rva{0x1018}, RelocationKind::Dir32, "symbol-right", 0,
                                                    std::nullopt, ReferenceState::Unresolved});
    };
    require(pair.oracle.apply("Insert reference", insert) && pair.editor.apply("Insert reference", insert), "Insert failed");
    const auto relinked = rebind_project_reference(pair.oracle.draft(), "reference", "symbol-right");
    replace("Rebind after insert", {relinked}, assign({relinked}));
    require(Access::indexed_storage(pair.editor.draft().references()) != nullptr, "Rebind did not use a native reference table");
    std::map<std::string, std::pair<std::string, std::uint64_t>> unsaved;
    for (const auto& r : pair.editor.draft().references()) unsaved[r.id] = {r.file, r.line};
    const auto oracle_changes = pair.oracle.prepare_save("Save shifted references");
    const auto changes = pair.editor.prepare_save("Save shifted references");
    require(changes.after_digest() == oracle_changes.after_digest(), "Prepared save with shifted rows differs");
    (void)commit_project_changes(pair.original, changes);
    const auto saved = load_project_snapshot(pair.directory.path / "base");
    pair.oracle.mark_saved(saved);
    pair.editor.mark_saved(saved);
    require(Access::indexed_storage(pair.editor.draft().references()) != nullptr, "Save discarded native reference rows");
    pair.same("save with shifted references");
    std::size_t relocated = 0;
    const auto mine = pair.editor.draft().materialize();
    for (const auto& expected : pair.oracle.draft().references) {
        const auto found = std::ranges::find(mine.references, expected.id, &ProjectReference::id);
        require(found != mine.references.end() && found->file == expected.file && found->line == expected.line,
                "Saved reference location differs from the legacy editor: " + expected.id);
        relocated += unsaved.at(expected.id) != std::pair{expected.file, static_cast<std::uint64_t>(expected.line)};
    }
    require(relocated > 0, "Shifted-row save did not move any reference location");
    pair.replay("after shifted save");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Reference undo failed"); pair.same("reference undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Reference redo failed"); pair.same("reference redo"); }
    // Every replay is native. The inserted reference's Undo and Redo have no
    // row-scoped proof, so they validate a counted materialization globally.
    require(pair.editor.work().fallback_replays == 0 && pair.editor.work().materializations >= 2,
            "Reference replacement replays fell back or skipped global validation");
}

// Native creation must match diffzilla::create_symbol inside a callback edit:
// refusals, derived identities, bytes, history and native insert/erase replays.
void symbol_creations_match_legacy_edits()
{
    Pair pair;
    const auto initial = pair.editor.draft();
    std::size_t created = 0;
    const auto create = [&](std::string label, const ProjectSymbol& record) {
        StableId expected_id, actual_id;
        const auto expected = refusal([&] { (void)pair.oracle.apply(label, [&](Project& p) { expected_id = create_symbol(p, record); }); });
        const auto actual = refusal([&] { actual_id = pair.editor.create_symbol(label, record); });
        require(expected == actual, "Symbol creation refusal differs for " + label + ": "
                + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_id == actual_id, "Created symbol identity differs for " + label + ": " + expected_id + " / " + actual_id);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Creation history accounting differs for " + label);
        if (!expected) ++created;
        pair.same(label);
    };
    ProjectSymbol base{"", "_created", "Created", "left", Rva{0x1008}, SymbolBinding::Local, SymbolKind::Function};
    create("Derived", base);
    require(identical<LogicalSection>(initial, pair.editor.draft()) && identical<Module>(initial, pair.editor.draft())
            && identical<Contribution>(initial, pair.editor.draft()) && identical<ProjectReference>(initial, pair.editor.draft())
            && identical<OpaqueType>(initial, pair.editor.draft()) && identical<Diagnostic>(initial, pair.editor.draft())
            && identical<CsvDocument>(initial, pair.editor.draft()) && !identical<ProjectSymbol>(initial, pair.editor.draft()),
            "Symbol creation did not keep unrelated family owners");
    create("Derived again", base);
    auto custom = base; custom.id = "custom"; custom.name = "_custom";
    create("Supplied", custom);
    auto taken = base; taken.id = "reference";
    create("Taken by a reference", taken);
    auto again = custom;
    create("Taken by a symbol", again);
    auto reserved = base; reserved.id = "anchor:left";
    create("Reserved", reserved);
    auto lines = base; lines.id = "line\nbreak";
    create("Line break identity", lines);
    auto missing = base; missing.contribution_id = "nope";
    create("Missing owner", missing);
    auto outside = base; outside.rva = Rva{0x1100};
    create("Outside", outside);
    auto untyped = base; untyped.type_id = "no-type";
    create("Missing type", untyped);
    auto typed = base; typed.name = "_typed"; typed.type_id = "type";
    create("Typed", typed);
    auto unnamed = base; unnamed.name.clear();
    create("Unnamed", unnamed);
    auto binding = base; binding.name = "_binding"; binding.binding = static_cast<SymbolBinding>(7);
    create("Unknown binding", binding);
    auto ownerless = base; ownerless.name = "_ownerless"; ownerless.contribution_id.clear(); ownerless.rva.reset();
    create("Ownerless", ownerless);
    auto provenance = base; provenance.name = "_sourced"; provenance.provenance = "missing-source:1";
    create("Provenance", provenance);
    require(created == 5, "Unexpected accepted symbol creations");
    // A later reference rebind to a created symbol replays on top of it.
    const auto bound = rebind_project_reference(pair.oracle.draft(), "reference", "custom");
    require(pair.oracle.apply("Bind created", [&](Project& p) { *std::ranges::find(p.references, bound.id, &ProjectReference::id) = bound; })
            && pair.editor.replace_references("Bind created", {bound}), "Binding a created symbol failed");
    pair.same("bind created");
    ModulePatch rename; rename.name = "Renamed after creation";
    require(pair.apply({ModuleOperation{"module", EditMode::Update, rename}}, "Rename after creation"),
            "Rename after creation failed");
    pair.replay("creations");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Creation undo failed"); pair.same("creation undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Creation redo failed"); pair.same("creation redo"); }
    const auto work = pair.editor.work();
    // Only the refused provenance-bearing record ran the legacy editor (one flat draft).
    require(work.fallback_applies == 0 && work.fallback_replays == 0 && work.materializations == 1,
            "Symbol creations fell back to the legacy algorithm: " + std::to_string(work.fallback_applies) + "/" + std::to_string(work.fallback_replays) + "/" + std::to_string(work.materializations));
    require(work.native_applies == created + 2, "Symbol creations were not applied natively");
}

// row_edits must report exactly the inserted/erased positions of random
// order-preserving edits, refuse reorders, changed rows and missing indexes,
// and remap every surviving row to its later position.
void row_edits_match_random_insertions_and_erasures()
{
    std::mt19937 random(0x5eed);
    const auto rows = [](const std::vector<ProjectSymbol>& values) {
        return Access::indexed_rows<ProjectSymbol>(
            std::make_shared<const detail::IndexedRecordTable<ProjectSymbol>>(detail::IndexedRecordTable<ProjectSymbol>::seal(values)));
    };
    const auto same = [](const ProjectSymbol& a, const ProjectSymbol& b) { return a.rva == b.rva; };
    std::size_t next_id = 0;
    const auto make = [&] {
        ProjectSymbol symbol;
        symbol.id = "row-" + std::to_string(next_id++); symbol.name = "_row"; symbol.rva = Rva{static_cast<std::uint32_t>(next_id)};
        return symbol;
    };
    for (unsigned round = 0; round < 2000; ++round) {
        std::vector<ProjectSymbol> before(random() % 40);
        for (auto& symbol : before) symbol = make();
        std::vector<ProjectSymbol> after;
        std::vector<std::size_t> erased, inserted;
        for (std::size_t i = 0; i <= before.size(); ++i) {
            while (random() % 4 == 0) { inserted.push_back(after.size()); after.push_back(make()); }
            if (i == before.size()) break;
            if (random() % 4 == 0) erased.push_back(i);
            else after.push_back(before[i]);
        }
        const auto edits = detail::row_edits(rows(before), rows(after), same, 4096);
        require(edits && edits->erased == erased && edits->inserted == inserted, "row_edits reported different positions");
        const auto remap = edits->remap(before.size());
        for (std::size_t i = 0; i < before.size(); ++i) {
            const bool gone = std::ranges::binary_search(erased, i);
            require(gone ? remap[i] == detail::RowEdits::no_row
                         : remap[i] < after.size() && after[remap[i]].id == before[i].id, "row_edits remapped a row incorrectly");
        }
        require(!detail::row_edits(rows(before), rows(after), same, edits->erased.size() + edits->inserted.size() - 1)
                || edits->empty(), "row_edits exceeded its limit");
        if (after.size() >= 2) {
            auto swapped = after;
            std::swap(swapped.front(), swapped.back());
            const auto moved = detail::row_edits(rows(after), rows(swapped), same, 4096);
            require(!moved || swapped.front().id == after.front().id, "row_edits accepted a reorder");
            auto changed = after;
            changed[random() % changed.size()].rva = Rva{0xffffffff};
            require(!detail::row_edits(rows(after), rows(changed), same, 4096), "row_edits accepted a changed row");
        }
    }
    // A contiguous family without a stable-ID index cannot answer a middle lookup.
    std::vector<ProjectSymbol> plain{make(), make(), make()};
    auto shorter = plain; shorter.erase(shorter.begin());
    require(!detail::row_edits(Access::owned_rows<ProjectSymbol>(std::span<const ProjectSymbol>(plain), nullptr),
                               Access::owned_rows<ProjectSymbol>(std::span<const ProjectSymbol>(shorter), nullptr), same, 4096),
            "row_edits answered a lookup without an index");
}

// Native removal must match diffzilla::remove_symbol inside a callback edit.
void symbol_removals_match_legacy_edits()
{
    auto project = fixture(6);
    // A diagnostic naming a symbol makes release_record change another family.
    project.diagnostics.push_back({Severity::Warning, "symbol-note", "extra-symbol-4", "", "Names a symbol"});
    Pair pair(std::move(project));
    std::size_t removed = 0;
    const auto remove = [&](std::string label, const StableId& id) {
        bool expected_changed = false, actual_changed = false;
        const auto expected = refusal([&] { expected_changed = pair.oracle.apply(label, [&](Project& p) { remove_symbol(p, id); }); });
        const auto actual = refusal([&] { actual_changed = pair.editor.remove_symbol(label, id); });
        require(expected == actual, "Symbol removal refusal differs for " + label + ": "
                + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_changed == actual_changed, "Symbol removal change differs for " + label);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Removal history accounting differs for " + label);
        if (!expected) ++removed;
        pair.same(label);
    };
    remove("Middle", "extra-symbol-2");
    remove("Missing", "extra-symbol-2");
    remove("Bound", "symbol-right");
    remove("First", "symbol-left");
    remove("Last", "extra-symbol-5");
    remove("Named by a diagnostic", "extra-symbol-4");
    require(removed == 4, "Unexpected accepted symbol removals");
    ProjectSymbol created{"", "_created", "", "right", Rva{0x1028}, SymbolBinding::Local, SymbolKind::Data};
    StableId expected_id;
    require(pair.oracle.apply("Create", [&](Project& p) { expected_id = create_symbol(p, created); })
            && pair.editor.create_symbol("Create", created) == expected_id, "Creation after removals failed");
    pair.same("create after removals");
    remove("Created", expected_id);
    pair.replay("removals");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Removal undo failed"); pair.same("removal undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Removal redo failed"); pair.same("removal redo"); }
    const auto work = pair.editor.work();
    // The diagnostic-named removal ran the legacy editor once; its replays are
    // not symbol-only and use the legacy algorithm too.
    require(work.fallback_applies == 1 && work.native_applies == 5, "Unexpected native/fallback removal applies");
    require(work.fallback_replays > 0 && work.native_replays > 0, "Removal replays did not use both paths");
}

// Native splits must match diffzilla::split_contribution plus the GUI's allocation
// gate inside a callback edit: refusals, derived tails, bytes, history and replays.
void splits_match_legacy_edits()
{
    const auto split_fixture = [](bool overlapping) {
        auto project = fixture(3);
        project.symbols.push_back({"symbol-inner", "_inner", "", "left", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Data, 4});
        project.references.push_back({"inner-reference", "left", Rva{0x1014}, RelocationKind::Dir32, "symbol-left", 0,
                                      Rva{0x1000}, ReferenceState::Accepted});
        project.references.push_back({"tail-reference", "left", Rva{0x101c}, RelocationKind::Dir32, "anchor:right", 0,
                                      Rva{0x1020}, ReferenceState::Unresolved});
        project.sections.push_back({"other", ".other", Rva{0x3000}, 0x3100});
        if (overlapping) project.contributions.push_back({"over", "module", "section", Rva{0x1018}, 4, SectionKind::Data, 4});
        return project;
    };
    std::size_t accepted = 0;
    const auto split = [&](Pair& pair, std::string label, const SplitRequest& request) {
        StableId expected_id, actual_id;
        const auto expected = refusal([&] { (void)pair.oracle.apply(label, [&](Project& p) {
            Project before; before.sections = p.sections; before.contributions = p.contributions;
            expected_id = split_contribution(p, request);
            check_allocation_changes(before, p);
        }); });
        const auto actual = refusal([&] { actual_id = pair.editor.split_contribution(label, request); });
        require(expected == actual, "Split refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_id == actual_id, "Split tail identity differs for " + label);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Split history accounting differs for " + label);
        if (!expected) ++accepted;
        pair.same(label);
    };
    Pair pair(split_fixture(false));
    split(pair, "Missing", {"missing", Rva{0x1010}});
    split(pair, "Outside", {"left", Rva{0x1020}});
    split(pair, "At start", {"left", Rva{0x1000}});
    split(pair, "Straddling field", {"left", Rva{0x1006}});
    split(pair, "Taken tail", {"left", Rva{0x1010}, "symbol-right"});
    split(pair, "Reserved tail", {"left", Rva{0x1010}, "anchor:left"});
    split(pair, "Named section crossing", {"left", Rva{0x1010}, "", "other"});
    split(pair, "Missing section", {"left", Rva{0x1010}, "", "no-section"});
    split(pair, "Derived tail", {"left", Rva{0x1010}});
    split(pair, "Supplied tail", {"right", Rva{0x1030}, "right-tail"});
    split(pair, "Derived again", {"left", Rva{0x1008}});
    pair.replay("splits");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Split undo failed"); pair.same("split undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Split redo failed"); pair.same("split redo"); }
    const auto work = pair.editor.work();
    require(accepted == 3 && work.native_applies == 3 && work.fallback_applies == 0 && work.fallback_replays == 0
            && work.materializations == 0, "Splits did not run natively");
    Pair overlapping(split_fixture(true));
    split(overlapping, "New overlap", {"left", Rva{0x1010}});
    split(overlapping, "Inherited overlap stays", {"left", Rva{0x101c}});
}

// Native allocation creation/update must match the callback edits the GUI
// ran: diffzilla create/update plus check_allocation_changes with the edited
// allocation optionally deliberate.
void contribution_edits_match_legacy_edits()
{
    auto project = fixture(2);
    project.sections.push_back({"other", ".other", Rva{0x3000}, 0x3100});
    Pair pair(std::move(project));
    std::size_t changed = 0;
    const auto gated = [](Project& p, bool deliberate, const auto& edit) {
        Project before; before.sections = p.sections; before.contributions = p.contributions;
        const StableId id = edit(p);
        check_allocation_changes(before, p, deliberate ? std::vector<StableId>{id} : std::vector<StableId>{});
        return id;
    };
    const auto create = [&](std::string label, const Contribution& record, bool deliberate) {
        StableId expected_id, actual_id;
        const auto expected = refusal([&] { (void)pair.oracle.apply(label, [&](Project& p) {
            expected_id = gated(p, deliberate, [&](Project& q) { return create_contribution(q, record); }); }); });
        const auto actual = refusal([&] { actual_id = pair.editor.create_contribution(label, record, deliberate); });
        require(expected == actual, "Creation refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_id == actual_id, "Created allocation identity differs for " + label);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Creation history differs for " + label);
        changed += !expected;
        pair.same(label);
    };
    const auto update = [&](std::string label, const StableId& id, const std::function<void(Contribution&)>& patch, bool deliberate) {
        auto replacement = *std::ranges::find(pair.oracle.draft().contributions, id, &Contribution::id);
        patch(replacement);
        bool expected_changed = false, actual_changed = false;
        const auto expected = refusal([&] { expected_changed = pair.oracle.apply(label, [&](Project& p) {
            (void)gated(p, deliberate, [&](Project& q) { update_contribution(q, replacement); return replacement.id; }); }); });
        const auto actual = refusal([&] { actual_changed = pair.editor.update_contribution(label, replacement, deliberate); });
        require(expected == actual, "Update refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_changed == actual_changed, "Update change differs for " + label);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Update history differs for " + label);
        changed += !expected && actual_changed;
        pair.same(label);
    };
    create("Derived", {"", "module", "section", Rva{0x1100}, 0x20, SectionKind::Data}, false);
    create("Derived again", {"", "module", "section", Rva{0x1100}, 0x10, SectionKind::Code}, true);
    create("Supplied", {"made", "old-module", "section", Rva{0x1200}, 0x10, SectionKind::Data}, false);
    create("Taken", {"made", "module", "section", Rva{0x1300}, 0x10, SectionKind::Data}, false);
    create("Reserved", {"anchor:x", "module", "section", Rva{0x1300}, 0x10, SectionKind::Data}, false);
    create("Missing module", {"", "nobody", "section", Rva{0x1300}, 0x10, SectionKind::Data}, false);
    create("Missing section", {"", "module", "nowhere", Rva{0x1300}, 0x10, SectionKind::Data}, false);
    create("Empty", {"", "module", "section", Rva{0x1300}, 0, SectionKind::Data}, false);
    create("Overlap", {"", "module", "section", Rva{0x1010}, 0x8, SectionKind::Data}, false);
    create("Deliberate overlap", {"", "module", "section", Rva{0x1010}, 0x8, SectionKind::Data}, true);
    create("Crossing", {"", "module", "other", Rva{0x30f0}, 0x20, SectionKind::Data}, false);
    create("Deliberate crossing", {"", "module", "other", Rva{0x30f0}, 0x20, SectionKind::Data}, true);
    update("Grow", "made", [](Contribution& c) { c.size = 0x40; }, false);
    update("Same", "made", [](Contribution&) {}, false);
    update("Kind and alignment", "made", [](Contribution& c) { c.kind = SectionKind::Code; c.alignment = 16; c.comdat = true; }, false);
    update("Bad alignment", "made", [](Contribution& c) { c.alignment = 3; }, false);
    update("Missing module", "made", [](Contribution& c) { c.module_id = "nobody"; }, false);
    update("Missing section", "made", [](Contribution& c) { c.section_id = "nowhere"; }, false);
    update("Empty", "made", [](Contribution& c) { c.size = 0; }, false);
    update("Symbol outside", "left", [](Contribution& c) { c.rva = Rva{0x1010}; c.size = 0x10; }, false);
    update("Reference outside", "left", [](Contribution& c) { c.size = 0x6; }, false);
    update("New overlap", "made", [](Contribution& c) { c.rva = Rva{0x1018}; c.size = 0x10; }, false);
    update("Deliberate new overlap", "made", [](Contribution& c) { c.rva = Rva{0x1018}; c.size = 0x10; }, true);
    update("Module move", "made", [](Contribution& c) { c.module_id = "module"; }, false);
    pair.replay("contribution edits");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Contribution undo failed"); pair.same("contribution undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Contribution redo failed"); pair.same("contribution redo"); }
    const auto work = pair.editor.work();
    require(changed > 0 && work.native_applies == changed && work.fallback_applies == 0 && work.fallback_replays == 0
            && work.materializations == 0, "Allocation edits did not run natively");
}

// Native merges must match diffzilla::merge_contributions inside a callback edit:
// owners and anchor targets/addends move to the head, the next row is erased.
void merges_match_legacy_edits()
{
    auto project = fixture(2);
    project.contributions.push_back({"middle", "module", "section", Rva{0x1020}, 0x10, SectionKind::Data, 4});
    project.contributions.push_back({"after", "module", "section", Rva{0x1030}, 0x10, SectionKind::Data, 4});
    project.contributions.push_back({"code-after", "module", "section", Rva{0x1040}, 0x10, SectionKind::Code, 4});
    // "right" is now only an overlapping row of another module; keep it out of the way.
    project.contributions[1].rva = Rva{0x1800};
    project.symbols[1].rva = Rva{0x1800};
    project.references[0].observed_target = Rva{0x1800};
    project.symbols.push_back({"symbol-middle", "_middle", "", "middle", Rva{0x1024}, SymbolBinding::Local, SymbolKind::Data, 4});
    project.references.push_back({"middle-field", "middle", Rva{0x1028}, RelocationKind::Dir32, "anchor:after", 4,
                                  Rva{0x1034}, ReferenceState::Accepted});
    project.references.push_back({"anchored", "left", Rva{0x1008}, RelocationKind::Dir32, "anchor:middle", 2,
                                  Rva{0x1022}, ReferenceState::Accepted});
    project.diagnostics.push_back({Severity::Warning, "after-note", "after", "", "Names an allocation"});
    Pair pair(std::move(project));
    std::size_t accepted = 0;
    const auto merge = [&](std::string label, const StableId& id, const StableId& next) {
        bool expected_changed = false, actual_changed = false;
        const auto expected = refusal([&] { expected_changed = pair.oracle.apply(label, [&](Project& p) { merge_contributions(p, id, next); }); });
        const auto actual = refusal([&] { actual_changed = pair.editor.merge_contributions(label, id, next); });
        require(expected == actual, "Merge refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
        require(expected || expected_changed == actual_changed, "Merge change differs for " + label);
        require(pair.editor.history_bytes() == pair.oracle.history_bytes(), "Merge history differs for " + label);
        accepted += !expected;
        pair.same(label);
    };
    merge("Self", "left", "left");
    merge("Missing head", "nothing", "middle");
    merge("Missing next", "left", "nothing");
    merge("Not adjacent", "left", "after");
    merge("Other module", "left", "right");
    merge("Other kind", "after", "code-after");
    merge("Middle row", "left", "middle");
    merge("Diagnostic-named", "left", "after");
    pair.replay("merges");
    while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Merge undo failed"); pair.same("merge undo"); }
    while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Merge redo failed"); pair.same("merge redo"); }
    const auto work = pair.editor.work();
    require(accepted == 2 && work.native_applies == 1 && work.fallback_applies == 1, "Merges did not use the expected paths");
}

// Random splits, merges, Undo and Redo move references between owners and
// anchors. Each step must match the legacy editor, so the editor's allocation
// row index must follow every move in both directions.
void split_merge_sequences_match_legacy_edits()
{
    for (unsigned seed = 1; seed <= 3; ++seed) {
        auto project = fixture();
        for (unsigned i = 0; i < 6; ++i) {
            const auto id = "c" + std::to_string(i);
            const auto start = 0x1100u + 0x40u * i;
            project.contributions.push_back({id, "module", "section", Rva{start}, 0x40, SectionKind::Data, 4});
            project.symbols.push_back({"s" + std::to_string(i), "_s" + std::to_string(i), "", id, Rva{start},
                                       SymbolBinding::External, SymbolKind::Data, 4});
            for (unsigned field = 0; field < 8; ++field) {
                const auto target = field % 3 == 0 ? "anchor:c" + std::to_string((i + field) % 6) : std::string("symbol-left");
                project.references.push_back({"r" + std::to_string(i) + "-" + std::to_string(field), id, Rva{start + field * 8},
                    RelocationKind::Dir32, target, 0, std::nullopt, ReferenceState::Unresolved});
            }
        }
        Pair pair(std::move(project));
        std::mt19937 random(seed);
        const auto pick = [&](std::size_t size) { return std::uniform_int_distribution<std::size_t>(0, size - 1)(random); };
        for (unsigned step = 0; step < 60; ++step) {
            const auto label = "seed " + std::to_string(seed) + " step " + std::to_string(step);
            std::vector<Contribution> rows;
            for (const auto& c : pair.oracle.draft().contributions) if (c.module_id == "module" && c.id != "left") rows.push_back(c);
            std::ranges::sort(rows, {}, [](const Contribution& c) { return c.rva.value; });
            const auto choice = pick(20);
            if (choice < 7 && !rows.empty()) {
                const auto& c = rows[pick(rows.size())];
                if (c.size < 8) continue;
                const SplitRequest request{c.id, Rva{c.rva.value + 4u * static_cast<std::uint32_t>(1 + pick(c.size / 4 - 1))}};
                StableId expected_id, actual_id;
                const auto expected = refusal([&] { (void)pair.oracle.apply(label, [&](Project& p) {
                    Project before; before.sections = p.sections; before.contributions = p.contributions;
                    expected_id = split_contribution(p, request);
                    check_allocation_changes(before, p);
                }); });
                const auto actual = refusal([&] { actual_id = pair.editor.split_contribution(label, request); });
                require(expected == actual, "Split refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
                require(expected || expected_id == actual_id, "Split tail identity differs for " + label);
            } else if (choice < 13 && rows.size() > 1) {
                const auto at = pick(rows.size() - 1);
                const auto& head = rows[at];
                const auto& next = rows[at + 1];
                bool expected_changed = false, actual_changed = false;
                const auto expected = refusal([&] { expected_changed = pair.oracle.apply(label, [&](Project& p) { merge_contributions(p, head.id, next.id); }); });
                const auto actual = refusal([&] { actual_changed = pair.editor.merge_contributions(label, head.id, next.id); });
                require(expected == actual, "Merge refusal differs for " + label + ": " + expected.value_or("accepted") + " / " + actual.value_or("accepted"));
                require(expected || expected_changed == actual_changed, "Merge change differs for " + label);
            } else if (choice < 17) {
                require(pair.editor.undo() == pair.oracle.undo(), "Undo availability differs for " + label);
            } else {
                require(pair.editor.redo() == pair.oracle.redo(), "Redo availability differs for " + label);
            }
            // History bytes are not compared here: they count allocated string and
            // vector capacities, which differ between the two editors' copy paths.
            pair.same(label);
        }
    }
}

// The windowed difference must equal the complete keyed comparison exactly.
void windowed_difference_matches_complete_comparison()
{
    using namespace detail::editor_history;
    std::uint64_t seed = 0x9e3779b97f4a7c15ull;
    const auto next = [&](std::uint64_t bound) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed % bound; };
    const auto describe = [](const RecordChanges<OpaqueType>& value) {
        std::string out;
        for (const auto& change : value.records)
            out += change.id + (change.before ? ":" + change.before->name : ":-") + (change.after ? ">" + change.after->name : ">-") + ';';
        if (value.order) {
            out += "|";
            for (const auto& position : value.order->changed)
                out += value.records.at(position.record).id + '@' + std::to_string(position.before) + '>' + std::to_string(position.after) + ',';
            out += "|";
            for (const auto& move : value.order->moved) out += move.id + '@' + std::to_string(move.before) + '>' + std::to_string(move.after) + ',';
        }
        return out;
    };
    std::size_t windows = 0;
    for (unsigned round = 0; round < 4000; ++round) {
        std::vector<OpaqueType> before;
        const auto size = next(40);
        for (std::size_t i = 0; i < size; ++i) before.push_back({"t" + std::to_string(i), "n" + std::to_string(i)});
        auto after = before;
        std::size_t created = size;
        for (auto edits = next(5); edits; --edits) {
            switch (next(4)) {
            case 0: after.insert(after.begin() + static_cast<std::ptrdiff_t>(next(after.size() + 1)),
                                 OpaqueType{"t" + std::to_string(created++), "new"}); break;
            case 1: if (!after.empty()) after.erase(after.begin() + static_cast<std::ptrdiff_t>(next(after.size()))); break;
            case 2: if (!after.empty()) after[next(after.size())].name += "*"; break;
            default:
                if (after.size() > 1) {
                    const auto from = next(after.size());
                    auto value = after[from];
                    after.erase(after.begin() + static_cast<std::ptrdiff_t>(from));
                    after.insert(after.begin() + static_cast<std::ptrdiff_t>(next(after.size() + 1)), std::move(value));
                }
            }
        }
        const auto expected = difference_window<OpaqueType>(before, after, 0);
        const auto actual = difference(before, after);
        require(describe(expected) == describe(actual), "Windowed difference differs: " + describe(expected) + " / " + describe(actual));
        windows += actual.order.has_value();
        // Replaying both directions must reproduce each table exactly.
        auto forward = before; restore(forward, actual, true);
        auto backward = after; restore(backward, actual, false);
        require(describe(difference_window<OpaqueType>(forward, after, 0)).empty()
                && describe(difference_window<OpaqueType>(backward, before, 0)).empty(), "Windowed difference does not replay");
    }
    std::cout << "windowed difference matched " << windows << " order-changing tables\n";
}

// Editor-based APIs run unchanged in a session; partial failures match ProjectEditor.
void legacy_sessions_match_editor_semantics()
{
    Pair pair;
    SymbolPatch rename; rename.name = "_session";
    pair.apply({SymbolOperation{"symbol-left", EditMode::Update, rename}}, "Convert symbols");
    const auto work = [](ProjectEditor& editor) {
        require(editor.apply("Session first", [](Project& p) { p.types.push_back({"session-type", "Session", 4, 4, ""}); }),
                "Session first apply did not change");
        (void)editor.apply("Session second", [](Project& p) { p.types.push_back({"", "Invalid", 4, 4, ""}); });
    };
    const auto expected = refusal([&] { work(pair.oracle); });
    const auto actual = refusal([&] { (void)pair.editor.legacy(work); });
    require(expected && expected == actual, "Session partial failure differs");
    pair.same("session partial failure");
    require(pair.editor.undo_labels().back() == "Session first", "Session did not keep its completed group");
    require(!pair.editor.legacy([](ProjectEditor&) {}), "Empty session reported a change");
    pair.replay("session");
}


Project weak_name_fixture(bool declarations = true)
{
    auto p = fixture();
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    if (!declarations) return p;
    p.extra_tables = {
        {"sources.csv", metadata_schema(MetadataKind::Source).header,
            {{"weak-source", "Synthetic editor weak-name tests", std::string(64,'b'), "4"}}},
        {"evidence/weak.csv", metadata_schema(MetadataKind::Evidence).header, {
            {"weak-main","weak-external-v1","symbol-right","weak-source","1",
                R"({"version":1,"unit_kind":"module","unit":"module","name":"_Weak","fallback_kind":"symbol","search":2})"},
            {"weak-other","weak-external-v1","symbol-right","weak-source","2",
                R"({"version":1,"unit_kind":"module","unit":"module","name":"_OtherWeak","fallback_kind":"symbol","search":2})"},
            {"weak-cross","weak-external-v1","symbol-left","weak-source","3",
                R"({"version":1,"unit_kind":"module","unit":"old-module","name":"_CrossUnit","fallback_kind":"symbol","search":2})"},
            {"weak-field","weak-reference-v1","reference","weak-source","4",
                R"({"version":1,"declaration":"weak-main","context":"canonical","source":"","addend":0})"}
        }}
    };
    return p;
}

void weak_names_match_full_validation()
{
    for (const bool declared : {false,true}) {
        Pair pair(weak_name_fixture(declared));
        const auto original = pair.editor.draft();
        SymbolPatch patch; patch.name = "_renamed";
        require(pair.apply({SymbolOperation{"symbol-right",EditMode::Update,patch}},"Weak rename"),
            "Weak name edit failed");
        require(others_identical(original,pair.editor.draft()),"Name edit changed an unrelated retained family");
        pair.replay("weak name");
        patch = {}; patch.display_name = "Friendly weak fallback";
        pair.apply({SymbolOperation{"symbol-right",EditMode::Update,patch}},"Weak display");
        // The mapper sends a full form, including unchanged geometry/type fields.
        const auto& current = pair.oracle.draft().symbols.back();
        patch.name = "_full_form"; patch.contribution_id = current.contribution_id;
        patch.rva = *current.rva; patch.binding = current.binding; patch.kind = current.kind;
        patch.size = *current.size; patch.type_id = current.type_id;
        patch.catalog_id = current.catalog_id; patch.provenance = current.provenance;
        pair.apply({SymbolOperation{"symbol-right",EditMode::Update,patch}},"Weak full form");
        pair.replay("weak full form");
        auto work = pair.editor.work();
        require(work.native_applies == 3 && work.native_replays == 4 && work.fallback_applies == 0
                && work.fallback_replays == 0 && work.materializations == 0,
            "Weak names or their history left the native path");

        for (const std::string name : {"", "bad\nname", "_Weak", "_OtherWeak"}) {
            if (!declared && (name == "_Weak" || name == "_OtherWeak")) continue;
            const auto retained = pair.editor.draft();
            const auto labels = pair.editor.undo_labels();
            SymbolPatch bad; bad.name = name;
            require(!pair.apply({SymbolOperation{"symbol-right",EditMode::Update,bad}},"Invalid weak name"),
                "Invalid name was adopted");
            require(Access::same_source(retained,pair.editor.draft()) && labels == pair.editor.undo_labels(),
                "Refusal changed revision/history");
        }
        if (declared) {
            patch = {}; patch.name = "_CrossUnit";
            require(pair.apply({SymbolOperation{"symbol-right",EditMode::Update,patch}},"Other unit name"),
                "Other-unit weak name was incorrectly treated as an implicit chain");
            SymbolPatch first; first.name = "_temporary";
            SymbolPatch last; last.name = "_OtherWeak";
            require(!pair.apply({SymbolOperation{"symbol-left",EditMode::Update,first},
                SymbolOperation{"symbol-right",EditMode::Update,last}},"Late collision"),
                "Late collision did not roll back the whole batch");
        }
        // Actual geometry and optional-field changes retain complete validation.
        const auto before = pair.editor.work().fallback_applies;
        patch = {}; patch.display_name = "Clear size"; patch.size = ClearField{};
        require(pair.apply({SymbolOperation{"symbol-right",EditMode::Update,patch}},"Weak geometry"),
            "Legal geometry edit failed");
        // Without a weak record no weak feature is derived, and the ordinary native path validates it fully.
        const bool weak = pair.editor.draft().required_features().contains("weak-externals");
        require(weak == declared && pair.editor.work().fallback_applies == before + (weak ? 1u : 0u),
            "Geometry edit incorrectly entered the name-only path");
        pair.replay("weak geometry");
        const auto fallbacks = pair.editor.work().fallback_applies;
        patch = {}; patch.type_id = "";
        pair.apply({SymbolOperation{"symbol-left",EditMode::Update,patch}},"Weak type change");
        ModulePatch module; module.name = "Mixed update";
        patch = {}; patch.display_name = "Mixed label";
        pair.apply({ModuleOperation{"module",EditMode::Update,module},
            SymbolOperation{"symbol-left",EditMode::Update,patch}},"Weak mixed update");
        require(pair.editor.work().fallback_applies == fallbacks + (weak ? 2u : 0u),
            "Type/mixed edit incorrectly entered name-only validation");
    }
    for (const auto phase : {"editor-copy","editor-validation","check-structure","draft-adopting"}) {
        Pair pair(weak_name_fixture());
        auto retained = pair.editor.draft();
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        bool seen = false;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == phase && progress.completed == 0) { seen = true; stop.request_stop(); }
        };
        SymbolPatch patch; patch.name = "_cancelled";
        bool cancelled = false;
        try { (void)pair.editor.apply(std::vector<Operation>{SymbolOperation{"symbol-right",EditMode::Update,patch}},
            "Cancelled weak name",std::nullopt,nullptr,&control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(seen && cancelled && Access::same_source(retained,pair.editor.draft()) && !pair.editor.can_undo(),
            "Cancelled weak edit changed the revision");
    }
    {
        Pair pair(weak_name_fixture());
        SymbolPatch patch; patch.name = "_owned_request";
        std::vector<Operation> ops{SymbolOperation{"symbol-right",EditMode::Update,patch}};
        NativeTaskControl control; bool seen = false;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "check-structure" && !seen) { seen = true; ops.clear(); }
        };
        require(pair.editor.apply(ops,"Owned weak request",std::nullopt,nullptr,&control).changed && seen,
            "Owned weak batch failed");
        require(pair.editor.draft().symbols().find_id("symbol-right")->name == "_owned_request",
            "Progress callback changed the owned batch");
    }
    {
        auto mutable_project = weak_name_fixture();
        auto borrowed = Access::borrow(mutable_project);
        require(!detail::name_edit_context(borrowed,nullptr),
            "Borrowed header established name-only eligibility");
        Pair pair;
        detail::EditorChangeScope scope; scope.symbols={"symbol-left"};
        require(!detail::validate_name_update(pair.editor.draft(),pair.editor.draft(),scope,nullptr),
            "Ordinary project was admitted through the name-only validator");
        Pair weak(weak_name_fixture());
        const auto before = weak.editor.draft();
        auto next = before;
        auto header = std::make_shared<Project>(weak.original.project());
        Access::set_header(next,header);
        require(!detail::validate_name_update(before,next,scope,nullptr),
            "Changed header established name-only eligibility");
        next = before;
        auto owner = std::make_shared<Project>(weak.original.project());
        owner->references.front().addend = 1;
        Access::family<ProjectReference>(next) = Access::owned_rows<ProjectReference>(owner->references,owner);
        require(!detail::validate_name_update(before,next,scope,nullptr),
            "Changed reference family established name-only eligibility");
    }
}

// A mapping with replicated copies and a replicated initializer role, a generated role, a library module, a grouped
// section name and an absolute symbol, as a large real mapping has them; with weak, also a weak external. None of
// these rules reads a symbol's name except the weak one and the replicated byte limit.
Project name_feature_fixture(bool weak = false)
{
    auto p = fixture();
    p.schema_version = 3;
    for (const auto* feature : {"replicated-definitions", "generated-symbol-roles", "library-modules",
                                "grouped-section-names", "absolute-references"})
        p.required_features[feature] = 1;
    if (weak) p.required_features["weak-externals"] = 1;
    p.contributions.push_back({"init-code", "module", "section", Rva{0x1040}, 0x10, SectionKind::Code, 4});
    p.symbols.push_back({"symbol-init", "_InitShared", "", "init-code", Rva{0x1040}, SymbolBinding::Local,
                         SymbolKind::Function, 0x10});
    ProjectSymbol absolute;
    absolute.id = "symbol-absolute"; absolute.name = "_Absolute"; absolute.binding = SymbolBinding::External;
    absolute.kind = SymbolKind::Data; absolute.absolute_value = 0x1234;
    p.symbols.push_back(absolute);
    const auto detail = [](std::initializer_list<std::pair<const char*, std::string>> fields) {
        std::string text = "{";
        for (const auto& [key, value] : fields)
            text += (text.size() > 1 ? "," : "") + std::string("\"") + key + "\":" + value;
        return text + "}";
    };
    const auto quoted = [](std::string value) { return "\"" + value + "\""; };
    std::vector<std::vector<std::string>> rows{
        {"replicas", "replicated-definition-v1", "symbol-left", "feature-source", "1",
            detail({{"version", "1"}, {"linkage", quoted("?Shared@@3HA")}, {"home", quoted("copy-left")},
                    {"policy", quoted("per-unit")}, {"verification_digest", quoted("")}})},
        {"copy-left", "replicated-copy-v1", "symbol-left", "feature-source", "2",
            detail({{"version", "1"}, {"group", quoted("replicas")}, {"unit_kind", quoted("module")}, {"unit", quoted("module")}})},
        {"copy-right", "replicated-copy-v1", "symbol-right", "feature-source", "3",
            detail({{"version", "1"}, {"group", quoted("replicas")}, {"unit_kind", quoted("module")}, {"unit", quoted("old-module")}})},
        {"init-left", "replicated-role-v1", "symbol-init", "feature-source", "4",
            detail({{"version", "1"}, {"copy", quoted("copy-left")}, {"role", quoted("initializer")},
                    {"entity_kind", quoted("symbol")}, {"unit_kind", quoted("module")}, {"unit", quoted("module")},
                    {"parent", quoted("")}})},
        {"role-right", "generated-role-v1", "symbol-right", "feature-source", "5",
            detail({{"version", "1"}, {"role", quoted("string-literal")}, {"owner", quoted("")}})},
        {"library-old", "library-module-v1", "old-module", "feature-source", "6",
            detail({{"version", "1"}, {"archive", quoted("old.lib")}, {"member", quoted("old.obj")}})},
        {"grouped-left", "grouped-section-v1", "left", "feature-source", "7",
            detail({{"version", "1"}, {"name", quoted(".data$r")}})}};
    if (weak)
        rows.push_back({"weak-main", "weak-external-v1", "symbol-right", "feature-source", "8",
            R"({"version":1,"unit_kind":"module","unit":"module","name":"_Weak","fallback_kind":"symbol","search":2})"});
    p.extra_tables = {
        {"sources.csv", metadata_schema(MetadataKind::Source).header,
            {{"feature-source", "Synthetic name-edit features", std::string(64, 'c'), std::to_string(rows.size())}}},
        {"evidence/features.csv", metadata_schema(MetadataKind::Evidence).header, std::move(rows)}};
    return p;
}

// Every accepted revision also passes complete validation, so the comparison cannot pass while both editors skip
// a rule.
void fully_valid(const RevisionEditor& editor, std::string_view step)
{
    const auto refused = refusal([&] { detail::validate_structure(editor.draft().materialize(), nullptr); });
    require(!refused, std::string("Complete validation refuses the revision after ") + std::string(step) + ": " +
            refused.value_or(""));
}

// Renames in a mapping with these features take the native path and give the same files, refusals and history
// as the complete editor, including renames of replicated copies, of a replicated role's symbol, of a symbol with
// a generated role, and with weak externals beside them.
void names_in_replicated_mappings_match_full_validation()
{
    for (const bool weak : {false, true}) {
        Pair pair(name_feature_fixture(weak));
        for (const auto* feature : {"replicated-definitions", "generated-symbol-roles", "library-modules",
                                    "grouped-section-names", "absolute-references"})
            require(pair.editor.draft().required_features().contains(feature), std::string("Fixture lost feature ") + feature);
        require(pair.editor.draft().required_features().contains("weak-externals") == weak, "Fixture weak feature differs");
        const auto original = pair.editor.draft();
        const auto rename = [&](const char* id, const std::string& name, const std::string& label) {
            SymbolPatch patch; patch.name = name;
            require(pair.apply({SymbolOperation{id, EditMode::Update, patch}}, label), label + " failed");
            fully_valid(pair.editor, label);
        };
        rename("symbol-left", "_value$renamed", "Rename home copy");
        require(others_identical(original, pair.editor.draft()), "Name edit changed an unrelated retained family");
        const auto read = replicated_definitions(pair.editor.draft());
        require(std::ranges::any_of(read.copies, [](const ReplicatedCopy& c) { return c.id == "copy-left" && c.raw_name == "_value$renamed"; }),
                "The replicated model does not read the new name");
        pair.replay("home copy");
        rename("symbol-init", "_InitSharedRenamed", "Rename initializer role symbol");
        require(std::ranges::any_of(replicated_definitions(pair.editor.draft()).roles,
                                    [](const ReplicatedRole& r) { return r.id == "init-left" && r.raw_name == "_InitSharedRenamed"; }),
                "The replicated role does not read the new name");
        // The mapper's full form, with unchanged geometry and type fields, on a copy that also has a generated role
        // and, with weak, is a weak fallback.
        const auto& current = *std::ranges::find(pair.oracle.draft().symbols, "symbol-right", &ProjectSymbol::id);
        SymbolPatch patch; patch.name = "_right_renamed"; patch.display_name = "Right copy"; patch.contribution_id = current.contribution_id;
        patch.rva = *current.rva; patch.binding = current.binding; patch.kind = current.kind;
        patch.size = *current.size; patch.type_id = current.type_id;
        require(pair.apply({SymbolOperation{"symbol-right", EditMode::Update, patch}}, "Rename other copy"), "Full form failed");
        fully_valid(pair.editor, "full form");
        patch = {}; patch.display_name = "Absolute label";
        pair.apply({SymbolOperation{"symbol-absolute", EditMode::Update, patch}}, "Label absolute symbol");
        fully_valid(pair.editor, "absolute label");
        pair.replay("other copy");
        auto work = pair.editor.work();
        require(work.native_applies == 4 && work.native_replays == 4 && work.fallback_applies == 0 &&
                work.fallback_replays == 0 && work.materializations == 0,
                "Renames in a replicated mapping or their history left the native path");

        // Refusals match and leave the revision and history as they were, also for a batch that fails late.
        std::vector<std::string> invalid{"", "bad\nname"};
        if (weak) invalid.push_back("_Weak");
        for (const auto& name : invalid) {
            const auto retained = pair.editor.draft();
            const auto labels = pair.editor.undo_labels();
            SymbolPatch bad; bad.name = name;
            const char* target = name == "_Weak" ? "symbol-right" : "symbol-left";
            require(!pair.apply({SymbolOperation{target, EditMode::Update, bad}}, "Invalid name"), "Invalid name was adopted: " + name);
            require(Access::same_source(retained, pair.editor.draft()) && labels == pair.editor.undo_labels(),
                    "Refusal changed revision/history");
            SymbolPatch first; first.name = "_first";
            require(!pair.apply({SymbolOperation{"symbol-init", EditMode::Update, first},
                                 SymbolOperation{target, EditMode::Update, bad}}, "Late refusal"),
                    "Late refusal did not roll back the whole batch");
            require(Access::same_source(retained, pair.editor.draft()), "Late refusal changed the revision");
        }
        // Each change other than a name takes the complete path, accepted or refused, and still matches.
        const auto falls_back = [&](std::vector<Operation> operations, const std::string& label) {
            const auto before = pair.editor.work().fallback_applies;
            const auto native = pair.editor.work().native_applies;
            const bool accepted = pair.apply(operations, label);
            require(pair.editor.work().native_applies == native, label + " took the name-only path");
            require(!accepted || pair.editor.work().fallback_applies == before + 1, label + " did not take the complete path");
            if (accepted) fully_valid(pair.editor, label);
        };
        patch = {}; patch.size = std::uint64_t{0x10};
        falls_back({SymbolOperation{"symbol-left", EditMode::Update, patch}}, "Resize home copy");
        patch = {}; patch.kind = SymbolKind::Function;
        falls_back({SymbolOperation{"symbol-right", EditMode::Update, patch}}, "Change copy kind");
        patch = {}; patch.name = "_mixed"; patch.type_id = "";
        falls_back({SymbolOperation{"symbol-left", EditMode::Update, patch}}, "Rename and change type");
        patch = {}; patch.binding = SymbolBinding::External;
        falls_back({SymbolOperation{"symbol-init", EditMode::Update, patch}}, "Change role symbol binding");
        ModulePatch module; module.name = "Mixed update";
        patch = {}; patch.name = "_mixed_batch";
        falls_back({ModuleOperation{"module", EditMode::Update, module}, SymbolOperation{"symbol-left", EditMode::Update, patch}},
                   "Rename with a module edit");
        while (pair.editor.can_undo()) { require(pair.editor.undo() && pair.oracle.undo(), "Undo chain failed"); pair.same("undo chain"); }
        require(others_identical(original, pair.editor.draft()), "Undo chain replaced unchanged families");
        while (pair.editor.can_redo()) { require(pair.editor.redo() && pair.oracle.redo(), "Redo chain failed"); pair.same("redo chain"); }
        fully_valid(pair.editor, "redo chain");
    }
}

// A replicated copy and a replicated role keep their symbol's name, and the bytes a read of the replicated records
// may keep count it. Near that limit, the name-only path refuses a longer name exactly when complete validation
// does, with the same message, and still accepts one that fits.
void replicated_name_limit_refusals_match_full_validation()
{
    Pair pair(name_feature_fixture(true));
    const auto restore = [] { detail::set_replicated_byte_limit_for_testing(std::nullopt); };
    struct Guard { std::function<void()> done; ~Guard() { done(); } } guard{restore};
    const auto kept = replicated_definitions(pair.editor.draft()).retained_bytes;
    // Room for ten more bytes of copy or role names: each is kept twice.
    detail::set_replicated_byte_limit_for_testing(kept + 20);
    const auto grown = [&](const char* id, std::size_t more) {
        auto name = std::ranges::find(pair.oracle.draft().symbols, std::string_view(id), &ProjectSymbol::id)->name;
        return name + std::string(more, 'x');
    };
    const auto native = pair.editor.work().native_applies;
    for (const auto* id : {"symbol-left", "symbol-init"}) {
        SymbolPatch patch; patch.name = grown(id, 11);
        std::optional<std::string> mine;
        try { (void)pair.editor.apply(std::vector<Operation>{SymbolOperation{id, EditMode::Update, patch}}, "Too long", std::nullopt, nullptr); }
        catch (const ValidationError& error) { mine = error.what(); }
        require(mine && mine->find("Replicated mapping memory budget exceeded") != std::string::npos,
                std::string("The name-only path accepted a name over the replicated limit: ") + id);
        require(!pair.apply({SymbolOperation{id, EditMode::Update, patch}}, "Too long"), "A name over the limit was adopted");
    }
    // A rename that grows two copies of the group in one batch counts both.
    SymbolPatch five; five.name = grown("symbol-left", 6);
    SymbolPatch six; six.name = grown("symbol-right", 5);
    require(!pair.apply({SymbolOperation{"symbol-left", EditMode::Update, five}, SymbolOperation{"symbol-right", EditMode::Update, six}},
                        "Two longer copies"), "Two copies over the limit together were adopted");
    // Exactly at the limit is accepted, and a longer name for a symbol no replicated record keeps costs nothing.
    SymbolPatch fits; fits.name = grown("symbol-left", 10);
    require(pair.apply({SymbolOperation{"symbol-left", EditMode::Update, fits}}, "Fits"), "A name at the limit was refused");
    fully_valid(pair.editor, "name at the limit");
    SymbolPatch plain; plain.name = grown("symbol-absolute", 200);
    require(pair.apply({SymbolOperation{"symbol-absolute", EditMode::Update, plain}}, "Plain"), "A plain rename was refused");
    // A shorter name gives room back.
    SymbolPatch shorter; shorter.name = "_s";
    require(pair.apply({SymbolOperation{"symbol-init", EditMode::Update, shorter}}, "Shorter"), "A shorter name was refused");
    require(pair.editor.work().native_applies >= native + 3 && pair.editor.work().fallback_applies == 0,
            "A rename near the limit left the name-only path");
    pair.replay("limit");
}

// With DIFFZILLA_REVISION_EDITOR_MAPPING set to a copy of a real mapping, renames of replicated copies and roles,
// generated roles, weak declarations and plain functions give the same files and history as the complete editor.
// The copy is only read.
void real_mapping_renames_match_full_validation()
{
    const auto folder = std::getenv("DIFFZILLA_REVISION_EDITOR_MAPPING");
    if (!folder || !*folder) ::diffzilla::test::skip("DIFFZILLA_REVISION_EDITOR_MAPPING is not set");
    const auto snapshot = load_project_snapshot(folder);
    ProjectEditor oracle(snapshot);
    RevisionEditor editor(snapshot);
    const auto same = [&](std::string_view step) {
        const auto mine = editor.draft().materialize();
        require(files(oracle.base(), mine) == files(oracle.base(), oracle.draft()),
                std::string("Revision bytes differ: ") + std::string(step));
        require(editor.undo_labels() == oracle.undo_labels() && editor.redo_labels() == oracle.redo_labels() &&
                editor.is_dirty() == oracle.is_dirty(), std::string("Revision history differs: ") + std::string(step));
    };
    const auto& model = snapshot.project();
    std::vector<StableId> chosen;
    const auto pick = [&](const StableId& id) {
        if (std::ranges::find(chosen, id) != chosen.end() ||
            !std::ranges::any_of(model.symbols, [&](const ProjectSymbol& s) { return s.id == id; }))
            return false;
        chosen.push_back(id);
        return true;
    };
    // Two symbols of each kind of record, then two plain functions.
    std::map<std::string, int> taken;
    for (const auto& table : model.extra_tables)
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows)
                if (row.size() > 2 && (row[1] == "replicated-copy-v1" || row[1] == "replicated-role-v1" ||
                                       row[1] == "generated-role-v1" || row[1] == "weak-external-v1") &&
                    taken[row[1]] < 2 && pick(row[2]))
                    ++taken[row[1]];
    int plain = 0;
    for (const auto& symbol : model.symbols)
        if (symbol.kind == SymbolKind::Function && symbol.rva && plain < 2 && pick(symbol.id)) ++plain;
    require(chosen.size() >= 4, "The mapping has too few symbols to rename");
    std::chrono::steady_clock::duration legacy_time{}, native_time{};
    for (const auto& id : chosen) {
        SymbolPatch patch; patch.name = std::ranges::find(model.symbols, id, &ProjectSymbol::id)->name + "_renamed";
        const std::vector<Operation> operations{SymbolOperation{id, EditMode::Update, patch}};
        auto start = std::chrono::steady_clock::now();
        const auto expected = apply_operations(oracle, operations, "Rename " + id, std::nullopt, nullptr);
        legacy_time += std::chrono::steady_clock::now() - start;
        start = std::chrono::steady_clock::now();
        const auto actual = editor.apply(operations, "Rename " + id, std::nullopt, nullptr);
        native_time += std::chrono::steady_clock::now() - start;
        require(expected.changed && actual.changed, "A rename did not change the mapping");
        same("rename " + id);
    }
    for (std::size_t i = 0; i < chosen.size(); ++i) { require(editor.undo() && oracle.undo(), "Undo failed"); same("undo"); }
    for (std::size_t i = 0; i < chosen.size(); ++i) { require(editor.redo() && oracle.redo(), "Redo failed"); same("redo"); }
    // The renamed mapping also passes complete validation, whatever path either editor took.
    fully_valid(editor, "the real renames");
    const auto ms = [](auto time) { return std::chrono::duration_cast<std::chrono::milliseconds>(time).count(); };
    std::cout << "renames " << chosen.size() << ": complete editor " << ms(legacy_time) << " ms, native "
              << ms(native_time) << " ms; native applies " << editor.work().native_applies << ", replays "
              << editor.work().native_replays << ", fallbacks " << editor.work().fallback_applies << '/'
              << editor.work().fallback_replays << '\n';
    require(editor.work().fallback_applies == 0 && editor.work().fallback_replays == 0,
            "A rename in the real mapping left the native path");
}

// After the one-time family conversion, a rename path-copies one leaf.
void native_updates_do_not_scale_with_unrelated_records()
{
    const auto measure = [](std::size_t unrelated) {
        Pair pair(fixture(unrelated));
        SymbolPatch first; first.name = "_converted";
        require(pair.editor.apply(std::vector<Operation>{SymbolOperation{"symbol-left", EditMode::Update, first}}, "Convert").changed,
                "Conversion edit failed");
        SymbolPatch second; second.name = "_measured";
        const std::vector<Operation> operations{SymbolOperation{"symbol-left", EditMode::Update, second}};
        benchmark::begin_allocations();
        bool changed = false;
        try { changed = pair.editor.apply(operations, "Measured").changed; }
        catch (...) { (void)benchmark::end_allocations(); throw; }
        const auto traffic = benchmark::end_allocations();
        require(changed, "Measured edit failed");
        benchmark::begin_allocations();
        try { require(pair.editor.undo() && pair.editor.redo(), "Measured replay failed"); }
        catch (...) { (void)benchmark::end_allocations(); throw; }
        const auto replay = benchmark::end_allocations();
        return std::pair{traffic, replay};
    };
    // Both populations fill 128-row leaves: a replacement rebinds one leaf's IDs,
    // so only logarithmic path depth may grow (8x rows add three levels).
    const auto small = measure(4096), large = measure(32768);
    std::cout << "native rename bytes " << small.first.requested_bytes << '/' << large.first.requested_bytes
              << " calls " << small.first.calls << '/' << large.first.calls
              << "; undo+redo bytes " << small.second.requested_bytes << '/' << large.second.requested_bytes << '\n';
    require(large.first.requested_bytes <= small.first.requested_bytes * 5 / 4
            && large.second.requested_bytes <= small.second.requested_bytes * 5 / 4,
            "Native rename traffic grows with unrelated records");
}

void local_settings_undo_and_save()
{
    Pair pair;
    const auto local = with_diff_build_paths(pair.editor.draft().diff_configuration(), {"", "../local", {}, {}, {}}, DiffSettingsFile::ThisMachine);
    require(pair.editor.update_diff_configuration("Local settings", local), "Local edit was a no-op");
    require(pair.editor.is_dirty() && pair.editor.draft().diff_configuration() == local, "Local edit was not adopted");
    require(pair.editor.undo() && pair.editor.draft().diff_configuration().local_text().empty(), "Undo kept local settings");
    require(pair.editor.redo() && pair.editor.draft().diff_configuration() == local, "Redo lost local settings");
    const auto changes = pair.editor.prepare_save("Save local only");
    require(changes.files().empty() && !changes.empty(), "Local-only save disappeared");
    require(refusal([&] { pair.editor.mark_saved(pair.editor.base()); }).has_value(),
        "Local-only Save accepted a snapshot without the saved local settings");
    const auto saved = commit_project_changes(pair.editor.base(), changes);
    pair.editor.mark_saved(saved.snapshot);
    require(!pair.editor.is_dirty() && pair.editor.draft().diff_configuration() == local, "Local save did not mark clean");
    require(pair.editor.undo() && pair.editor.is_dirty() && pair.editor.draft().diff_configuration().local_text().empty(), "Undo after Save lost local history");
}

// Undo and redo of one edit at a time, where the edit changes only the field or row that a derived feature follows.
// A change the history leaves out is either dropped as a no-op or stays after Undo has taken its feature back.
void undo_and_redo_restore_fields_and_their_features()
{
    auto project = fixture();
    project.symbols[0].size = 4;
    project.symbols.push_back({"item", "_item", "", "left", Rva{0x1010}, SymbolBinding::External, SymbolKind::Data, 4});
    project.symbols.push_back({"fixed", "__fixed", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Data});
    project.symbols.push_back({"constant", "__constant", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Data});
    project.symbols.back().absolute_value = 8;
    project.references.push_back({"fixed-reference", "left", Rva{0x1018}, RelocationKind::Dir32, "constant"});
    derive_format_state(project);
    Pair pair(project);

    using State = std::pair<std::map<std::string, std::string>, std::map<std::string, unsigned>>;
    const auto state = [&] {
        const auto draft = pair.editor.draft().materialize();
        require(draft.required_features == derived_required_features(draft)
                && draft.schema_version == derived_schema_version(draft, draft.required_features),
                "The features of the draft do not follow its records");
        return State{files(pair.original, draft), draft.required_features};
    };
    std::vector<State> states{state()};
    const auto adopt = [&](std::string_view label) {
        states.push_back(state());
        const auto& before = states[states.size() - 2];
        require(states.back() != before, std::string(label) + " changed nothing");
        require(pair.editor.undo() && pair.oracle.undo(), "Undo was not available");
        pair.same(std::string(label) + " undo");
        require(state() == before, std::string(label) + ": Undo did not restore the mapping");
        require(pair.editor.redo() && pair.oracle.redo(), "Redo was not available");
        pair.same(std::string(label) + " redo");
        require(state() == states.back(), std::string(label) + ": Redo did not restore the edit");
    };
    const auto symbol = [&](std::string label, StableId id, const SymbolPatch& patch) {
        require(pair.apply({SymbolOperation{std::move(id), EditMode::Update, patch}}, label), label + " was dropped as a no-op");
        adopt(label);
    };
    const auto edit = [&](std::string label, const std::function<void(Project&)>& change) {
        require(pair.oracle.apply(label, change) && pair.editor.apply(label, change), label + " was dropped as a no-op");
        adopt(label);
    };
    SymbolPatch patch;
    patch.lead = 4; symbol("First lead", "item", patch);
    patch.lead = 8; symbol("Longer lead", "item", patch);
    patch.lead = 0; symbol("Last lead removed", "item", patch);
    patch = {}; patch.absolute_value = std::uint32_t{0}; symbol("Absolute value", "fixed", patch);
    patch = {}; patch.absolute_module_id = "module"; symbol("Defining module", "fixed", patch);
    patch.absolute_module_id = "old-module"; symbol("Other defining module", "fixed", patch);
    patch.absolute_module_id = ""; symbol("Defining module removed", "fixed", patch);
    for (const bool common : {true, false, true}) {
        ContributionPatch allocation; allocation.common = common;
        const std::string label = common ? "COMMON allocation" : "COMMON allocation cleared";
        require(pair.apply({ContributionOperation{"right", EditMode::Update, allocation}}, label), label + " was dropped as a no-op");
        adopt(label);
    }
    edit("Absolute observation", [](Project& p) { std::ranges::find(p.references, "fixed-reference", &ProjectReference::id)->observed_absolute_value = 8; });
    edit("Absolute observation removed", [](Project& p) { std::ranges::find(p.references, "fixed-reference", &ProjectReference::id)->observed_absolute_value.reset(); });
    edit("Library aliases", [](Project& p) {
        p.modules.push_back({"oldnames", "oldnames/constant", "oldnames/constant.obj", "modules/oldnames.toml", ModuleOrigin::Library});
        auto sources = std::ranges::find(p.extra_tables, "sources.csv", &CsvDocument::path);
        if (sources == p.extra_tables.end())
            sources = p.extra_tables.insert(sources, {"sources.csv", metadata_schema(MetadataKind::Source).header, {}});
        sources->rows.push_back({"library", "OLDNAMES.LIB", std::string(64, 'a'), "8"});
        CsvDocument records{"evidence/library.csv", metadata_schema(MetadataKind::Evidence).header, {}};
        for (const std::string name : {"_old", "_older"})
            records.rows.push_back({"alias" + name, "weak-external-v1", "item", "library", "1",
                                    R"({"version":1,"unit_kind":"module","unit":"oldnames","name":")" + name
                                        + R"(","fallback_kind":"symbol","search":3})"});
        p.extra_tables.push_back(std::move(records));
        ProjectReference reference{"aliased", "left", Rva{0x101c}, RelocationKind::Dir32, "item"};
        p.references.push_back(std::move(reference));
        derive_format_state(p);
    });
    const auto alias = [&](std::string label, std::optional<StableId> target, std::optional<StableId> id) {
        RelocationPatch change; change.target_id = std::move(target); change.alias_id = std::move(id);
        require(pair.apply({RelocationOperation{"aliased", EditMode::Update, change}}, label), label + " was dropped as a no-op");
        adopt(label);
    };
    alias("First alias", {}, "alias_old");
    alias("Other alias", {}, "alias_older");
    alias("Alias removed", {}, "");
    alias("Alias again", {}, "alias_old");
    alias("Another target", "symbol-right", {});
    edit("Grade", [](Project& p) {
        GradeOperation grade;
        grade.subject = "item"; grade.axis = GradeAxis::Extent; grade.grade = EvidenceGrade::Attested;
        grade.basis = "Exact allocation"; grade.start = 0x1010; grade.end = 0x1014;
        (void)detail::apply_grade(p, grade);
    });
    edit("Grade removed", [](Project& p) {
        std::erase_if(p.extra_tables, [](const CsvDocument& table) { return metadata_kind(table.path) == MetadataKind::Grade; });
    });
    ModulePatch origin;
    for (const auto value : {ModuleOrigin::Library, ModuleOrigin::Linker, ModuleOrigin::Object}) {
        origin.origin = value;
        const auto label = "Origin " + std::string(module_origin_name(value));
        require(pair.apply({ModuleOperation{"module", EditMode::Update, origin}}, label), label + " was dropped as a no-op");
        adopt(label);
    }
    // The whole history, one step at a time.
    for (auto at = states.size() - 1; at-- > 0;) require(pair.editor.undo() && state() == states[at], "Undo lost step " + std::to_string(at));
    require(!pair.editor.can_undo(), "The history has more steps than edits");
    for (std::size_t at = 1; at < states.size(); ++at) require(pair.editor.redo() && state() == states[at], "Redo lost step " + std::to_string(at));
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"local_settings_undo_and_save", local_settings_undo_and_save},
        {"undo_and_redo_restore_fields_and_their_features", undo_and_redo_restore_fields_and_their_features},
        {"native_updates_match_the_legacy_editor", native_updates_match_the_legacy_editor},
        {"weak_names_match_full_validation", weak_names_match_full_validation},
        {"names_in_replicated_mappings_match_full_validation", names_in_replicated_mappings_match_full_validation},
        {"replicated_name_limit_refusals_match_full_validation", replicated_name_limit_refusals_match_full_validation},
        {"real_mapping_renames_match_full_validation", real_mapping_renames_match_full_validation},
        {"fallback_operations_adopt_only_changed_families", fallback_operations_adopt_only_changed_families},
        {"proof_bearing_projects_use_the_legacy_algorithm", proof_bearing_projects_use_the_legacy_algorithm},
        {"retained_readers_save_and_reset", retained_readers_save_and_reset},
        {"cancellation_preserves_the_revision", cancellation_preserves_the_revision},
        {"legacy_sessions_match_editor_semantics", legacy_sessions_match_editor_semantics},
        {"reference_replacements_match_legacy_edits", reference_replacements_match_legacy_edits},
        {"windowed_difference_matches_complete_comparison", windowed_difference_matches_complete_comparison},
        {"symbol_creations_match_legacy_edits", symbol_creations_match_legacy_edits},
        {"symbol_removals_match_legacy_edits", symbol_removals_match_legacy_edits},
        {"row_edits_match_random_insertions_and_erasures", row_edits_match_random_insertions_and_erasures},
        {"splits_match_legacy_edits", splits_match_legacy_edits},
        {"contribution_edits_match_legacy_edits", contribution_edits_match_legacy_edits},
        {"merges_match_legacy_edits", merges_match_legacy_edits},
        {"split_merge_sequences_match_legacy_edits", split_merge_sequences_match_legacy_edits},
        {"native_updates_do_not_scale_with_unrelated_records", native_updates_do_not_scale_with_unrelated_records},
    });
}
