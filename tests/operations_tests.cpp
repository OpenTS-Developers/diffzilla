#include "../src/switch_storage_v2.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/seed.hpp"
#include "../src/editor_execution.hpp"
#include "../tools/allocation_counter.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include <stop_token>

#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <iostream>
#include <optional>
#include <set>
#include <type_traits>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

static_assert(std::is_same_v<decltype(std::declval<const Operation&>().data()), const OperationData&>);

using ::diffzilla::test::require;

template<class T> const T& record(const std::vector<T>& values, std::string_view id)
{
    const auto found = std::ranges::find(values, id, &T::id);
    if (found == values.end()) throw std::runtime_error("Missing operation fixture record");
    return *found;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-operations-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create operations test directory");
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
    Project project;
    project.id = "project"; project.name = "Operations fixture";
    project.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    project.sections = {{"section", ".data", Rva{0x1000}, 0x3000}};
    project.modules = {{"module", "main", "main.obj", "modules/main.toml"},
                       {"old-module", "old", "old.obj", "modules/old.toml"}};
    project.contributions = {
        {"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
        {"right", "module", "section", Rva{0x1020}, 0x20, SectionKind::Data, 4}
    };
    project.symbols = {
        {"symbol-left", "_left", "", "left", Rva{0x1000}, SymbolBinding::External, SymbolKind::Data, 0x20, "type"},
        {"symbol-right", "_right", "", "right", Rva{0x1020}, SymbolBinding::External, SymbolKind::Data, 0x20}
    };
    project.references = {{"reference", "left", Rva{0x1004}, RelocationKind::Dir32,
                           "symbol-right", 0, Rva{0x1020}, ReferenceState::Accepted}};
    project.types = {{"type", "Array", 0x20, 4, "types/shared.toml"}};
    project.diagnostics = {{Severity::Warning, "old-note", "right", "old-module", "Retained fixture note"}};
    return project;
}

ProjectSnapshot saved(const Project& project, const std::filesystem::path& path)
{
    save_project_new(project, path);
    return load_project_snapshot(path);
}

std::map<std::string, std::string> files(const ProjectSnapshot& base, const Project& draft)
{
    auto result = base.project().files.materialize();
    const auto changes = prepare_project_changes(base, draft, "Compare operation bytes");
    for (const auto& change : changes.files()) {
        if (change.after) result[change.path] = *change.after;
        else result.erase(change.path);
    }
    return result;
}

struct Session {
    TemporaryDirectory directory;
    ProjectSnapshot original;
    ProjectEditor editor;
    explicit Session(Project project = fixture())
        : original(saved(project, directory.path / "base")), editor(original) {}

    void parity(const std::vector<Operation>& operations, std::string_view edits)
    {
        ProjectEditor native(original);
        const auto path = directory.path / "request.toml";
        std::ofstream stream(path, std::ios::binary);
        stream.exceptions(std::ios::badbit | std::ios::failbit);
        stream << "schema_version=1\ndescription='Parity group'\nbase_digest='"
               << original.project().digest << "'\n" << edits;
        stream.close();
        require(apply_edit_request(native, path) == "Parity group", "Native description changed");
        const auto result = apply_operations(editor, operations, "Parity group", original.project().digest);
        require(result.changed && result.effects.size() == operations.size(), "Operation effects do not match the batch");
        require(files(original, editor.draft()) == files(original, native.draft()), "Typed and native batches produced different bytes");
        require(editor.undo_labels() == native.undo_labels(), "Typed and native undo labels differ");
        require(editor.undo() && native.undo(), "Parity group cannot be undone");
        require(files(original, editor.draft()) == files(original, native.draft()), "Typed and native undo bytes differ");
        require(editor.redo() && native.redo(), "Parity group cannot be redone");
        require(files(original, editor.draft()) == files(original, native.draft()), "Typed and native redo bytes differ");
    }

    void rejects(const std::vector<Operation>& operations, std::string_view message = {},
                 std::optional<std::string_view> digest = std::nullopt)
    {
    ::diffzilla::test::need(true, "Refusal helper reached");
        const auto before = files(original, editor.draft());
        const auto undo = editor.undo_labels(), redo = editor.redo_labels();
        bool rejected = false;
        try { (void)apply_operations(editor, operations, "Refused group", digest); }
        catch (const ValidationError& error) {
            rejected = true;
            if (!message.empty()) require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("Unexpected operation refusal: ") + error.what());
        }
        require(rejected, "Invalid typed batch was accepted");
        require(files(original, editor.draft()) == before, "Failed typed batch changed file bytes");
        require(editor.undo_labels() == undo && editor.redo_labels() == redo, "Failed typed batch changed history");
    }
};

void additions_parity()
{
    Session session;
    ModulePatch module; module.name = "Added"; module.object_path = "nested/added.obj";
    SectionPatch section; section.name = ".extra"; section.start = Rva{0x3000}; section.end = 0x4000;
    TypePatch type; type.size = std::uint64_t{16}; type.alignment = std::uint32_t{4}; type.bundle = "types/added.toml";
    ContributionPatch contribution;
    contribution.module_id = "added-module"; contribution.section_id = "added-section";
    contribution.rva = Rva{0x3000}; contribution.size = 0x80; contribution.kind = SectionKind::Bss;
    contribution.alignment = std::uint32_t{16};
    SymbolPatch symbol;
    symbol.name = "_added"; symbol.binding = SymbolBinding::External; symbol.kind = SymbolKind::Data;
    symbol.contribution_id = "added-contribution"; symbol.rva = Rva{0x3000}; symbol.size = std::uint64_t{16};
    symbol.type_id = "added-type"; symbol.catalog_id = "catalog-id";
    RelocationPatch reference;
    reference.contribution_id = "left"; reference.source = Rva{0x1008}; reference.kind = RelocationKind::Rel32;
    reference.target_id = "added-symbol"; reference.addend = -4; reference.state = ReferenceState::Accepted;
    reference.observed_target = Rva{0x2ffc};
    session.parity({ModuleOperation{"added-module", EditMode::Add, module},
        SectionOperation{"added-section", EditMode::Add, section}, TypeOperation{"added-type", EditMode::Add, type},
        ContributionOperation{"added-contribution", EditMode::Add, contribution},
        SymbolOperation{"added-symbol", EditMode::Add, symbol}, RelocationOperation{"added-reference", EditMode::Add, reference}}, R"(
[[edit]]
op='module'
id='added-module'
add=true
name='Added'
object_path='nested/added.obj'
[[edit]]
op='section'
id='added-section'
add=true
name='.extra'
start=0x3000
end=0x4000
[[edit]]
op='type'
id='added-type'
add=true
size=16
alignment=4
bundle='types/added.toml'
[[edit]]
op='contribution'
id='added-contribution'
add=true
module='added-module'
section='added-section'
rva=0x3000
size=0x80
kind='bss'
alignment=16
[[edit]]
op='symbol'
id='added-symbol'
add=true
name='_added'
binding='external'
kind='data'
contribution='added-contribution'
rva=0x3000
size=16
type='added-type'
catalog='catalog-id'
[[edit]]
op='relocation'
id='added-reference'
add=true
contribution='left'
source=0x1008
kind='rel32'
target='added-symbol'
addend=-4
state='accepted'
observed_target=0x2ffc
)");
}

void setters_and_clears_parity()
{
    Session session;
    SymbolPatch symbol;
    symbol.name = "_renamed"; symbol.display_name = "Readable"; symbol.contribution_id = "";
    symbol.rva = ClearField{}; symbol.size = ClearField{}; symbol.type_id = "";
    symbol.catalog_id = ""; symbol.binding = SymbolBinding::Local; symbol.kind = SymbolKind::Function;
    ContributionPatch contribution; contribution.alignment = ClearField{}; contribution.comdat = true; contribution.common = true;
    SectionPatch section; section.name = ".renamed";
    ModulePatch module; module.name = "Renamed"; module.object_path = "renamed.obj";
    TypePatch type; type.name = ""; type.size = ClearField{}; type.alignment = ClearField{};
    RelocationPatch reference; reference.observed_target = ClearField{}; reference.addend = 1;
    reference.kind = RelocationKind::Rel32; reference.state = ReferenceState::Rejected;
    session.parity({SymbolOperation{"symbol-left", EditMode::Update, symbol},
        ContributionOperation{"left", EditMode::Update, contribution}, SectionOperation{"section", EditMode::Update, section},
        ModuleOperation{"module", EditMode::Update, module}, TypeOperation{"type", EditMode::Update, type},
        RelocationOperation{"reference", EditMode::Update, reference}, RemoveDiagnosticOperation{"old-note", "right"}}, R"(
[[edit]]
op='symbol'
id='symbol-left'
name='_renamed'
display_name='Readable'
contribution=''
type=''
catalog=''
binding='local'
kind='function'
clear=['rva','size']
[[edit]]
op='contribution'
id='left'
clear=['alignment']
comdat=true
common=true
[[edit]]
op='section'
id='section'
name='.renamed'
[[edit]]
op='module'
id='module'
name='Renamed'
object_path='renamed.obj'
[[edit]]
op='type'
id='type'
name=''
clear=['size','alignment']
[[edit]]
op='relocation'
id='reference'
clear=['observed_target']
addend=1
kind='rel32'
state='rejected'
[[edit]]
op='diagnostic'
remove=true
code='old-note'
entity='right'
)");
    require(!record(session.editor.draft().symbols, "symbol-left").rva, "Symbol RVA clear was lost");
    require(!record(session.editor.draft().types, "type").alignment, "Type alignment clear was lost");
}

void allocation_parity()
{
    Session session;
    ContributionPatch contribution;
    contribution.module_id = "module"; contribution.section_id = "section"; contribution.rva = Rva{0x1030};
    contribution.size = 0x10; contribution.kind = SectionKind::Code;
    session.parity({SplitOperation{{"left", Rva{0x1010}, "left-tail", ""}},
        ResizeOperation{"right", {}, 0x1030}, ContributionOperation{"added", EditMode::Add, contribution},
        MergeOperation{"left", "left-tail"}, SectionSplitOperation{{"section", Rva{0x2000}, "section-tail", ".tail"}}}, R"(
[[edit]]
op='split'
id='left'
at=0x1010
tail='left-tail'
[[edit]]
op='resize'
id='right'
end=0x1030
[[edit]]
op='contribution'
id='added'
add=true
module='module'
section='section'
rva=0x1030
size=0x10
kind='code'
[[edit]]
op='merge'
id='left'
with='left-tail'
[[edit]]
op='split-section'
id='section'
at=0x2000
tail='section-tail'
name='.tail'
)");
}

void removal_and_rebind_parity()
{
    Session session;
    SymbolPatch symbol; symbol.contribution_id = "left";
    ContributionPatch contribution; contribution.size = 0x40;
    session.parity({ContributionOperation{"right", EditMode::Remove, {}},
        ModuleOperation{"old-module", EditMode::Remove, {}}, RebindOperation{"reference", "left"},
        SymbolOperation{"symbol-right", EditMode::Update, symbol}, ContributionOperation{"left", EditMode::Update, contribution}}, R"(
[[edit]]
op='contribution'
id='right'
remove=true
[[edit]]
op='module'
id='old-module'
remove=true
[[edit]]
op='rebind'
id='reference'
to='left'
[[edit]]
op='symbol'
id='symbol-right'
contribution='left'
[[edit]]
op='contribution'
id='left'
size=0x40
)");
    const auto& reference = session.editor.draft().references[0];
    require(reference.target_id == "anchor:left" && reference.addend == 0x20
        && reference.observed_target == Rva{0x1020}, "Rebinding changed the intended target or observation");

    SymbolPatch untype; untype.type_id = "";
    const std::vector<Operation> remove{RelocationOperation{"reference", EditMode::Remove, {}},
        SymbolOperation{"symbol-right", EditMode::Remove, {}}, SymbolOperation{"symbol-left", EditMode::Update, untype},
        TypeOperation{"type", EditMode::Remove, {}}};
    (void)apply_operations(session.editor, remove, "Remove unneeded records");
    require(session.editor.draft().references.empty() && session.editor.draft().types.empty(), "Record removal left rows behind");
}

void decisions_and_derived_ids()
{
    Session session;
    ReferenceFilter filter; filter.ids = {"reference"};
    session.parity({DecideOperation{filter, ReferenceState::Rejected}}, R"(
[[edit]]
op='decide'
id='reference'
state='rejected'
)");
    ReferenceFilter by_owner; by_owner.ids = {"reference"};
    const std::vector<Operation> accept{DecideOperation{by_owner, ReferenceState::Accepted}};
    const auto accepted = apply_operations(session.editor, accept, "Accept candidate");
    require(accepted.effects[0].decided_references == 1, "Decision count was not returned");

    SymbolPatch symbol; symbol.name = "_derived"; symbol.binding = SymbolBinding::External;
    symbol.kind = SymbolKind::Data; symbol.rva = Rva{0x1100};
    ContributionPatch contribution; contribution.module_id = "module"; contribution.section_id = "section";
    contribution.rva = Rva{0x1100}; contribution.size = 0x10; contribution.kind = SectionKind::Data;
    const auto expected_symbol = fresh_id(session.editor.draft(), "symbol", "_derived:0x1100");
    const auto expected_contribution = fresh_id(session.editor.draft(), "contribution", "section:0x1100");
    const std::vector<Operation> additions{SymbolOperation{"", EditMode::Add, symbol},
        ContributionOperation{"", EditMode::Add, contribution}};
    const auto created = apply_operations(session.editor, additions, "Derive identities");
    require(created.effects[0].created_ids == std::vector<StableId>{expected_symbol}
        && created.effects[1].created_ids == std::vector<StableId>{expected_contribution}, "Actual derived identities were not returned");
    const std::vector<Operation> again{SymbolOperation{"", EditMode::Add, symbol}};
    const auto expected_again = fresh_id(session.editor.draft(), "symbol", "_derived:0x1100");
    const auto repeated = apply_operations(session.editor, again, "Derive unused identity");
    require(repeated.effects[0].created_ids[0] == expected_again && expected_again != expected_symbol,
        "Derived identity suffixing changed");

    const std::vector<Operation> split{SplitOperation{{expected_contribution, Rva{0x1108}, "", ""}},
        SectionSplitOperation{{"section", Rva{0x2000}, "", ""}}};
    const auto tails = apply_operations(session.editor, split, "Derive split tails");
    require(tails.effects[0].created_ids.size() == 1 && tails.effects[1].created_ids.size() == 1,
        "Split tail identities were not returned");
}

// Compare the complete persisted model, not the loaded-base digest retained in draft().
void same_candidate(const ProjectSnapshot& base, const Project& first, const Project& second)
{
    require(files(base, first) == files(base, second), "Replay changed the complete serialized model");
    const auto a = prepare_project_changes(base, first, "Replay digest");
    const auto b = prepare_project_changes(base, second, "Replay digest");
    require(a.after_digest() == b.after_digest(), "Replay changed the candidate digest");
}

void deterministic_native_id_replay()
{
    auto project = fixture();
    project.symbols[0].size = 0x10;
    Session session(project);
    ProjectEditor second(session.original), explicit_replay(session.original);
    const auto id = [&](std::string_view kind, std::string_view key) {
        return derived_id(project.image.sha256, kind, key);
    };
    const auto tail = id("contribution", "left:0x1010");
    const auto section_tail = id("section-tail", "section:0x2000");
    const auto allocation = id("contribution", section_tail + ":0x2100");
    const auto symbol_id = id("symbol", "_replay:0x2100");
    const auto unknown_id = id("symbol", "_unknown");
    ContributionPatch contribution;
    contribution.module_id = "module"; contribution.section_id = section_tail;
    contribution.rva = Rva{0x2100}; contribution.size = 0x10; contribution.kind = SectionKind::Data;
    SymbolPatch symbol;
    symbol.name = "_replay"; symbol.binding = SymbolBinding::External; symbol.kind = SymbolKind::Data;
    symbol.contribution_id = allocation; symbol.rva = Rva{0x2100}; symbol.size = std::uint64_t{0x10};
    SymbolPatch unknown; unknown.name = "_unknown"; unknown.binding = SymbolBinding::External; unknown.kind = SymbolKind::Data;
    RelocationPatch reference;
    reference.contribution_id = allocation; reference.source = Rva{0x2104}; reference.kind = RelocationKind::Dir32;
    reference.target_id = symbol_id; reference.addend = 4; reference.observed_target = Rva{0x2104};
    reference.state = ReferenceState::Accepted;
    const std::vector<Operation> omitted{
        SplitOperation{{"left", Rva{0x1010}, "", ""}},
        SectionSplitOperation{{"section", Rva{0x2000}, "", ".tail"}},
        ContributionOperation{"", EditMode::Add, contribution}, SymbolOperation{"", EditMode::Add, symbol},
        SymbolOperation{"", EditMode::Add, unknown}, RelocationOperation{"composed-reference", EditMode::Add, reference}
    };
    const std::vector<Operation> explicit_ids{
        SplitOperation{{"left", Rva{0x1010}, tail, ""}},
        SectionSplitOperation{{"section", Rva{0x2000}, section_tail, ".tail"}},
        ContributionOperation{allocation, EditMode::Add, contribution}, SymbolOperation{symbol_id, EditMode::Add, symbol},
        SymbolOperation{unknown_id, EditMode::Add, unknown}, RelocationOperation{"composed-reference", EditMode::Add, reference}
    };
    const std::vector<std::vector<StableId>> expected{
        {tail}, {section_tail}, {allocation}, {symbol_id}, {unknown_id}, {"composed-reference"}};
    const auto apply_step = [&](ProjectEditor& editor, const Operation& operation) {
        return apply_operations(editor, std::span<const Operation>(&operation, 1), "Ordered replay");
    };
    for (std::size_t i = 0; i < omitted.size(); ++i) {
        const auto a = apply_step(session.editor, omitted[i]);
        const auto b = apply_step(second, omitted[i]);
        const auto c = apply_step(explicit_replay, explicit_ids[i]);
        require(a.changed && b.changed && c.changed && a.effects.size() == 1 && b.effects.size() == 1 && c.effects.size() == 1,
            "Replay lost a per-operation effect");
        require(a.effects[0].created_ids == expected[i] && b.effects[0].created_ids == expected[i]
            && c.effects[0].created_ids == expected[i], "Ordered omitted/explicit ID replay diverged");
        same_candidate(session.original, session.editor.draft(), second.draft());
        same_candidate(session.original, session.editor.draft(), explicit_replay.draft());
    }
    const auto& owned = record(session.editor.draft().symbols, symbol_id);
    const auto& composed = record(session.editor.draft().references, "composed-reference");
    require(owned.contribution_id == allocation && composed.contribution_id == allocation
        && composed.target_id == owned.id && composed.addend == 4 && composed.observed_target == Rva{0x2104},
        "Generated contribution/symbol/reference composition changed ownership or intent");

    // Exercise the contribution-then-symbol transaction used by define_project_record.
    // This target intentionally links project-only, not query/decoder libraries.
    const auto define = [&](ProjectEditor& editor) {
        std::vector<StableId> created;
        editor.apply("Define data _definition", [&](Project& draft) {
            Contribution value;
            value.module_id = "module"; value.section_id = section_tail; value.rva = Rva{0x2200};
            value.size = 0x10; value.kind = SectionKind::Data;
            created.push_back(create_contribution(draft, value));
            ProjectSymbol name;
            name.name = "_definition"; name.contribution_id = created.front(); name.rva = Rva{0x2200};
            name.binding = SymbolBinding::External; name.kind = SymbolKind::Data; name.size = 0x10;
            created.push_back(create_symbol(draft, name));
        });
        return created;
    };
    const std::vector<StableId> definition_ids{
        id("contribution", section_tail + ":0x2200"), id("symbol", "_definition:0x2200")};
    const auto first_definition = define(session.editor), second_definition = define(second);
    require(first_definition == definition_ids && second_definition == definition_ids,
        "Definition allocation/symbol IDs are not deterministic");
    contribution.rva = Rva{0x2200}; symbol.name = "_definition"; symbol.rva = Rva{0x2200}; symbol.contribution_id = definition_ids[0];
    const std::vector<Operation> definition_replay{ContributionOperation{definition_ids[0], EditMode::Add, contribution},
        SymbolOperation{definition_ids[1], EditMode::Add, symbol}};
    const auto result = apply_operations(explicit_replay, definition_replay, "Explicit definition replay");
    require(result.effects.size() == 2 && result.effects[0].created_ids == std::vector<StableId>{definition_ids[0]}
        && result.effects[1].created_ids == std::vector<StableId>{definition_ids[1]}, "Explicit definition replay lost generated IDs");
    same_candidate(session.original, session.editor.draft(), second.draft());
    same_candidate(session.original, session.editor.draft(), explicit_replay.draft());

    ProjectEditor batched(session.original);
    const auto batch = apply_operations(batched, omitted, "Identical ordered batch");
    require(batch.effects.size() == expected.size(), "Ordered batch lost operation effects");
    for (std::size_t i = 0; i < expected.size(); ++i)
        require(batch.effects[i].created_ids == expected[i], "Batch execution changed per-operation IDs");
    (void)apply_operations(batched, definition_replay, "Explicit definition replay");
    same_candidate(session.original, session.editor.draft(), batched.draft());
}

void occupied_native_and_auxiliary_ids()
{
    for (const auto kind : {"contribution", "section-tail", "symbol"}) {
        const std::string key = std::string(kind) == "contribution" ? "left:0x1010"
            : std::string(kind) == "section-tail" ? "section:0x2000" : "_occupied:0x1100";
        auto project = fixture(); project.symbols[0].size = 0x10;
        const auto base = derived_id(project.image.sha256, kind, key);
        const auto suffix2 = derived_id(project.image.sha256, kind, key + "#2");
        const auto suffix3 = derived_id(project.image.sha256, kind, key + "#3");
        // Native and auxiliary first-cell occupancy at both base and #2.
        for (const bool auxiliary_base : {false, true}) {
            auto occupied = project;
            occupied.types.push_back({auxiliary_base ? suffix2 : base, "Occupied", {}, {}, "types/shared.toml"});
            const auto& schema = metadata_schema(MetadataKind::Source);
            occupied.extra_tables.push_back({std::string(schema.default_path), schema.header,
                {{auxiliary_base ? base : suffix2, "ID occupancy", std::string(64, 'b'), "0"}}});
            Session session(occupied);
            require(fresh_id(session.editor.draft(), kind, key) == suffix3, "Native/auxiliary occupancy did not skip base and #2");
            std::vector<Operation> operations, explicit_collision;
            if (std::string(kind) == "contribution") {
                operations.emplace_back(SplitOperation{{"left", Rva{0x1010}, "", ""}});
                explicit_collision.emplace_back(SplitOperation{{"left", Rva{0x1010}, base, ""}});
            } else if (std::string(kind) == "section-tail") {
                operations.emplace_back(SectionSplitOperation{{"section", Rva{0x2000}, "", ""}});
                explicit_collision.emplace_back(SectionSplitOperation{{"section", Rva{0x2000}, suffix2, ""}});
            } else {
                SymbolPatch patch; patch.name = "_occupied"; patch.rva = Rva{0x1100};
                patch.binding = SymbolBinding::External; patch.kind = SymbolKind::Data;
                operations.emplace_back(SymbolOperation{"", EditMode::Add, patch});
                explicit_collision.emplace_back(SymbolOperation{base, EditMode::Add, patch});
            }
            session.rejects(explicit_collision, "already in use");
            const auto result = apply_operations(session.editor, operations, "Skip occupied IDs");
            require(result.effects.size() == 1 && result.effects[0].created_ids == std::vector<StableId>{suffix3},
                "Operation did not return first unoccupied #3 identity");
        }
    }
    Session session;
    const auto base = derived_id(session.editor.draft().image.sha256, "contribution", "section:0x1100");
    const auto next = derived_id(session.editor.draft().image.sha256, "contribution", "section:0x1100#2");
    ContributionPatch patch; patch.module_id = "module"; patch.section_id = "section";
    patch.rva = Rva{0x1100}; patch.size = 0x10; patch.kind = SectionKind::Data;
    const std::vector<Operation> operations{
        MetadataOperation{MetadataKind::Source, base, EditMode::Add,
            {{"label", "Occupy base"}, {"sha256", std::string(64, 'b')}, {"records", "0"}}},
        ContributionOperation{"", EditMode::Add, patch}};
    const auto result = apply_operations(session.editor, operations, "Auxiliary occupancy before add");
    require(result.effects[0].created_ids == std::vector<StableId>{base}
        && result.effects[1].created_ids == std::vector<StableId>{next}, "Sequential auxiliary add was invisible to ID generation");
}

void native_id_order_sensitivity()
{
    Session session;
    ProjectEditor reversed(session.original);
    SymbolPatch first; first.name = "_same"; first.rva = Rva{0x1100};
    first.binding = SymbolBinding::External; first.kind = SymbolKind::Data; first.display_name = "First";
    auto second = first; second.display_name = "Second";
    const std::vector<Operation> forward{SymbolOperation{"", EditMode::Add, first}, SymbolOperation{"", EditMode::Add, second}};
    const std::vector<Operation> backward{forward[1], forward[0]};
    const auto a = apply_operations(session.editor, forward, "Forward");
    const auto b = apply_operations(reversed, backward, "Reverse");
    const auto base = derived_id(session.editor.draft().image.sha256, "symbol", "_same:0x1100");
    const auto next = derived_id(session.editor.draft().image.sha256, "symbol", "_same:0x1100#2");
    require(a.effects[0].created_ids == std::vector<StableId>{base} && a.effects[1].created_ids == std::vector<StableId>{next}
        && b.effects[0].created_ids == std::vector<StableId>{base} && b.effects[1].created_ids == std::vector<StableId>{next},
        "Same-key sequential generation did not consume the base then #2");
    require(record(session.editor.draft().symbols, base).display_name == "First"
        && record(reversed.draft().symbols, base).display_name == "Second"
        && record(session.editor.draft().symbols, next).display_name == "Second"
        && record(reversed.draft().symbols, next).display_name == "First", "Replay reordered same-key operations");
    require(files(session.original, session.editor.draft()) != files(session.original, reversed.draft())
        && prepare_project_changes(session.original, session.editor.draft(), "Forward").after_digest()
        != prepare_project_changes(session.original, reversed.draft(), "Reverse").after_digest(),
        "Order-sensitive candidates unexpectedly have equal models/digests");
}

void required_source_and_evidence_ids()
{
    Session session;
    const MetadataOperation source{MetadataKind::Source, "source", EditMode::Add,
        {{"label", "Required identity"}, {"sha256", std::string(64, 'b')}, {"records", "1"}}};
    auto missing_source = source; missing_source.id.clear();
    session.rejects({missing_source}, "id");
    const MetadataOperation evidence{MetadataKind::Evidence, "", EditMode::Add,
        {{"source", "source"}, {"record", "1"}, {"kind", "note"}, {"entity", "symbol-left"}, {"detail", "No generated ID"}}};
    session.rejects({source, evidence}, "id");
    (void)apply_operations(session.editor, std::vector<Operation>{source}, "Known Source");
    session.rejects({evidence}, "id");
}

// The Modules panel's library choice: a reused archive source, one record per
// module, replacement of an existing record and removal.
void library_module_choice()
{
    Session session;
    const LibraryMemberChoice choice{"LIBCMT.LIB", std::string(64, 'c'), "fopen.obj", 3, 1};
    (void)apply_operations(session.editor, library_module_operations(session.editor.draft(), "module", choice), "Library");
    auto libraries = library_modules(session.editor.draft());
    require(libraries.modules.size() == 1 && libraries.modules.at("module").archive == "LIBCMT.LIB"
                && libraries.modules.at("module").member == "fopen.obj", "Library record was not added");
    require(session.editor.draft().schema_version >= 3 && session.editor.draft().required_features.at("library-modules") == 1,
            "Library record did not enable its feature");
    const auto sources = [&] {
        std::size_t count = 0;
        for (const auto& table : session.editor.draft().extra_tables)
            if (table.header == metadata_schema(MetadataKind::Source).header) count += table.rows.size();
        return count;
    };
    const auto before = sources();
    auto other = choice; other.member = 2; other.selector = "id:member-2";
    (void)apply_operations(session.editor, library_module_operations(session.editor.draft(), "module", other), "Replace");
    libraries = library_modules(session.editor.draft());
    require(libraries.modules.size() == 1 && libraries.modules.at("module").member == "id:member-2", "Library record was not replaced");
    require(sources() == before, "Same archive capture added a second source");
    (void)apply_operations(session.editor, library_module_operations(session.editor.draft(), "old-module", choice), "Second");
    require(library_modules(session.editor.draft()).modules.size() == 2, "Second library module was not added");
    (void)apply_operations(session.editor, remove_library_module_operations(session.editor.draft(), "module"), "Remove");
    libraries = library_modules(session.editor.draft());
    require(libraries.modules.size() == 1 && libraries.modules.contains("old-module"), "Library record was not removed");
    require(remove_library_module_operations(session.editor.draft(), "module").empty(), "Removal of nothing is not empty");
    auto outside = choice; outside.member = 3;
    try { (void)library_module_operations(session.editor.draft(), "module", outside); throw std::logic_error("accepted"); }
    catch (const ValidationError&) {}
    auto pathed = choice; pathed.archive = "lib/LIBCMT.LIB";
    try {
        (void)apply_operations(session.editor, library_module_operations(session.editor.draft(), "module", pathed), "Path");
        throw std::logic_error("accepted a path");
    } catch (const ValidationError&) {}
}

void atomic_failures_and_noops()
{
    Session session;
    session.editor.apply("Existing history", [](Project& project) { project.name = "renamed"; });
    require(session.editor.undo(), "Cannot prepare redo fixture");
    SymbolPatch renamed; renamed.name = "_partial";
    session.rejects({SymbolOperation{"symbol-left", EditMode::Update, renamed},
        TypeOperation{"partial-type", EditMode::Add, {}}, SymbolOperation{"missing", EditMode::Update, renamed}}, "ID does not exist");
    session.rejects({SymbolOperation{"new", EditMode::Add, renamed}}, "add requires binding");
    session.rejects({SymbolOperation{"symbol-left", EditMode::Remove, renamed}}, "remove cannot");
    session.rejects({RemoveDiagnosticOperation{"absent", ""}}, "matching code and entity");
    session.rejects({SymbolOperation{"symbol-left", EditMode::Update, renamed}}, "base_digest", "stale");
    session.rejects({}, "nonempty");
    renamed.name = std::string(1, static_cast<char>(0xff));
    session.rejects({SymbolOperation{"symbol-left", EditMode::Update, renamed}}, "UTF-8");
    ReferenceFilter invalid; invalid.ids = {"reference"}; invalid.module_id = "module";
    session.rejects({DecideOperation{invalid, ReferenceState::Accepted}}, "either an id or a filter");
    const auto redo = session.editor.redo_labels();
    const std::vector<Operation> noop{TypeOperation{"type", EditMode::Update, {}}};
    require(!apply_operations(session.editor, noop, "No change").changed, "No-op batch reported a change");
    require(session.editor.redo_labels() == redo && !session.editor.can_undo(), "No-op batch changed history");
}

// A module's object path and the comparison unit that owns its layout change in one batch, and a path
// another module or unit already has is refused with nothing changed.
void module_path_rename_refuses_a_taken_path()
{
    auto project = fixture();
    project.schema_version = 2;
    project.comparison_units = {{"main-tu", "module", "Main TU", "main.obj", {}, {}, {}},
                                {"extra-tu", "module", "Extra TU", "extra.obj", {}, {}, {}}};
    Session session(project);
    const auto rename = [](const std::string& path) {
        return std::vector<Operation>{
            ModuleOperation{"module", EditMode::Update, ModulePatch{std::string("renamed"), path}},
            ComparisonUnitOperation{"main-tu", EditMode::Update, ComparisonUnitPatch{std::nullopt, std::nullopt, path}}};
    };
    session.rejects(rename("old.obj"), "duplicate object path");
    session.rejects(rename("OLD.obj"), "duplicate object path");
    session.rejects(rename("extra.obj"), "duplicate comparison object path");
    const auto result = apply_operations(session.editor, rename("renamed.obj"), "Rename module renamed", std::nullopt);
    require(result.changed && session.editor.undo_labels().size() == 1, "A module and its layout unit took more than one step");
    const auto path = [&](const auto& records, std::string_view id) {
        return std::ranges::find(records, id, [](const auto& record) -> std::string_view { return record.id; })->object_path;
    };
    require(path(session.editor.draft().modules, "module") == "renamed.obj"
                && path(session.editor.draft().comparison_units, "main-tu") == "renamed.obj"
                && path(session.editor.draft().comparison_units, "extra-tu") == "extra.obj",
            "The module and its layout unit did not move together");
    require(session.editor.undo() && path(session.editor.draft().modules, "module") == "main.obj"
                && path(session.editor.draft().comparison_units, "main-tu") == "main.obj",
            "One undo did not restore both paths");
}
void conflict_gate()
{
    Session session;
    ContributionPatch extra; extra.module_id = "module"; extra.section_id = "section";
    extra.rva = Rva{0x1010}; extra.size = 0x10; extra.kind = SectionKind::Data;
    session.rejects({ContributionOperation{"extra", EditMode::Add, extra}}, "would overlap");
    const std::vector<Operation> deliberate{ContributionOperation{"extra", EditMode::Add, extra, true}};
    (void)apply_operations(session.editor, deliberate, "Deliberate overlap");
    SymbolPatch rename; rename.display_name = "Inherited overlap";
    const std::vector<Operation> unrelated{SymbolOperation{"symbol-left", EditMode::Update, rename}};
    (void)apply_operations(session.editor, unrelated, "Unrelated edit");
    require(allocation_conflicts(session.editor.draft()).overlaps.size() == 1, "An inherited conflict blocked or vanished");
    const std::vector<Operation> intermediate{ContributionOperation{"temporary", EditMode::Add, extra},
        ContributionOperation{"temporary", EditMode::Remove, {}}};
    require(!apply_operations(session.editor, intermediate, "Intermediate overlap").changed, "An intermediate conflict was judged");
    session.rejects({SectionSplitOperation{{"section", Rva{0x1008}, "section-tail", ""}}}, "would cross");
    const std::vector<Operation> crossing{SectionSplitOperation{{"section", Rva{0x1008}, "section-tail", ""}, true}};
    (void)apply_operations(session.editor, crossing, "Deliberate crossing");
    require(allocation_conflicts(session.editor.draft()).crossings.contains("left"), "A deliberate crossing was refused");
    rename.display_name = "Inherited crossing";
    const std::vector<Operation> inherited_crossing{SymbolOperation{"symbol-left", EditMode::Update, rename}};
    require(apply_operations(session.editor, inherited_crossing, "Edit beside a crossing").changed,
        "An inherited crossing blocked an unrelated edit");
}

const CsvDocument& table(const Project& project, MetadataKind kind)
{
    const auto found = std::ranges::find_if(project.extra_tables, [&](const CsvDocument& value) {
        return metadata_kind(value.path) == kind;
    });
    if (found == project.extra_tables.end()) throw std::runtime_error("Missing fixture metadata table");
    return *found;
}

void auxiliary_rows()
{
    Session session;
    const std::vector<Operation> add{
        MetadataOperation{MetadataKind::Alias, "alias", EditMode::Add,
            {{"symbol", "symbol-left"}, {"name", "Observed"}, {"source", "source"}, {"record", "1"}}},
        MetadataOperation{MetadataKind::Evidence, "evidence", EditMode::Add,
            {{"kind", "note"}, {"entity", "symbol-left"}, {"source", "source"}, {"record", "2"}, {"detail", "Retained fact"}}},
        MetadataOperation{MetadataKind::Range, "range", EditMode::Add,
            {{"module", "module"}, {"section", "section"}, {"start", "0x1000"}, {"end", "0x1040"},
             {"locked", "false"}, {"source", "source"}, {"record", "3"}}},
        MetadataOperation{MetadataKind::Source, "source", EditMode::Add,
            {{"label", "fixture"}, {"sha256", std::string(64, 'b')}, {"records", "3"}}}
    };
    const auto added = apply_operations(session.editor, add, "Add retained metadata");
    require(added.effects[0].created_ids == std::vector<StableId>{"alias"}, "Auxiliary identity was not returned");
    for (const auto kind : {MetadataKind::Source, MetadataKind::Alias, MetadataKind::Evidence, MetadataKind::Range}) {
        const auto& value = table(session.editor.draft(), kind);
        require(value.header == metadata_schema(kind).header && value.path == metadata_schema(kind).default_path,
            "A new auxiliary table has an unknown schema or path");
    }
    const auto persisted = session.directory.path / "auxiliary";
    save_project_new(session.editor.draft(), persisted);
    require(load_project(persisted).extra_tables.size() == 4, "Auxiliary rows did not round-trip");

    const std::vector<Operation> retained{
        MetadataOperation{MetadataKind::Alias, "untouched-alias", EditMode::Add,
            {{"symbol", "symbol-right"}, {"name", "Other observed name"}, {"source", "source"}, {"record", "1"}}},
        MetadataOperation{MetadataKind::Evidence, "pointer", EditMode::Add,
            {{"kind", "note"}, {"entity", "alias"}, {"source", "source"}, {"record", "1"}, {"detail", "Alias evidence"}}}
    };
    (void)apply_operations(session.editor, retained, "Retain related rows");
    session.rejects({MetadataOperation{MetadataKind::Alias, "alias", EditMode::Remove, {}}}, "The verification record points to an ID missing from the mapping");
    const std::vector<Operation> remove_pointer{MetadataOperation{MetadataKind::Evidence, "pointer", EditMode::Remove, {}}};
    (void)apply_operations(session.editor, remove_pointer, "Remove auxiliary pointer");
    const auto alias_before = table(session.editor.draft(), MetadataKind::Alias);
    const std::vector<Operation> update{
        MetadataOperation{MetadataKind::Alias, "alias", EditMode::Update, {{"name", "Updated"}}},
        MetadataOperation{MetadataKind::Evidence, "evidence", EditMode::Update, {{"entity", ""}, {"detail", "Other fact"}}},
        MetadataOperation{MetadataKind::Range, "range", EditMode::Update, {{"section", ""}, {"locked", "true"}}},
        MetadataOperation{MetadataKind::Source, "source", EditMode::Update, {{"label", "Updated source"}}}
    };
    (void)apply_operations(session.editor, update, "Update retained metadata");
    const auto& changed_alias = table(session.editor.draft(), MetadataKind::Alias);
    require(changed_alias.path == alias_before.path && changed_alias.rows[0][1] == alias_before.rows[0][1]
        && changed_alias.rows[0][3] == alias_before.rows[0][3] && changed_alias.rows[0][2] == "Updated"
        && changed_alias.rows[1] == alias_before.rows[1],
        "Auxiliary update changed placement or unselected fields");
    session.rejects({MetadataOperation{MetadataKind::Source, "source", EditMode::Remove, {}}}, "missing provenance source ID");
    session.rejects({MetadataOperation{MetadataKind::Source, "source", EditMode::Update, {{"records", "1"}}}}, "outside source records");
    session.rejects({MetadataOperation{MetadataKind::Alias, "alias", EditMode::Update, {{"symbol", "missing"}}}}, "missing alias symbol ID");
    session.rejects({MetadataOperation{MetadataKind::Evidence, "evidence", EditMode::Update, {{"entity", "missing"}}}}, "The verification record points to an ID missing from the mapping");
    session.rejects({MetadataOperation{MetadataKind::Range, "range", EditMode::Update, {{"module", "missing"}}}}, "missing mapping range owner");
    session.rejects({MetadataOperation{MetadataKind::Range, "range", EditMode::Update, {{"locked", "yes"}}}}, "boolean field");
    session.rejects({MetadataOperation{MetadataKind::Range, "range", EditMode::Update, {{"start", "invalid"}}}}, "numeric field");
    session.rejects({MetadataOperation{MetadataKind::Alias, "alias", EditMode::Update, {{"path", "arbitrary.csv"}}}}, "unknown field");
    session.rejects({MetadataOperation{MetadataKind::Alias, "alias", EditMode::Update, {{"name", "line\nline"}}}}, "line break");
    session.rejects({MetadataOperation{MetadataKind::Source, "source", EditMode::Update, {{"sha256", "invalid"}}}}, "SHA-256");
    session.rejects({MetadataOperation{MetadataKind::Alias, "symbol-left", EditMode::Add,
        {{"symbol", ""}, {"source", "source"}, {"record", "1"}}}}, "duplicate stable ID");
    session.rejects({MetadataOperation{MetadataKind::Alias, "alias", EditMode::Remove, {{"name", "not allowed"}}}}, "remove cannot");
    session.rejects({MetadataOperation{MetadataKind::Source, "source", EditMode::Update, {{"records", "4"}}},
        MetadataOperation{MetadataKind::Evidence, "bad", EditMode::Add,
            {{"source", "source"}, {"record", "5"}, {"kind", "note"}, {"detail", "Out of range"}}}}, "outside source records");

    const std::vector<Operation> remove{
        MetadataOperation{MetadataKind::Source, "source", EditMode::Remove, {}},
        MetadataOperation{MetadataKind::Range, "range", EditMode::Remove, {}},
        MetadataOperation{MetadataKind::Evidence, "evidence", EditMode::Remove, {}},
        MetadataOperation{MetadataKind::Alias, "alias", EditMode::Remove, {}},
        MetadataOperation{MetadataKind::Alias, "untouched-alias", EditMode::Remove, {}}
    };
    (void)apply_operations(session.editor, remove, "Remove retained metadata");
    for (const auto& value : session.editor.draft().extra_tables) require(value.rows.empty(), "Auxiliary removal left a row behind");
    require(session.editor.undo(), "Auxiliary batch cannot be undone");
    require(table(session.editor.draft(), MetadataKind::Source).rows[0][1] == "Updated source", "Auxiliary undo lost updated fields");
}

void auxiliary_budgets()
{
    Session session;
    std::vector<Operation> sources;
    for (std::size_t index = 0; index < 4097; ++index) {
        sources.emplace_back(MetadataOperation{MetadataKind::Source, "source-" + std::to_string(index), EditMode::Add,
            {{"label", "fixture"}, {"sha256", std::string(64, 'b')}, {"records", "0"}}});
    }
    session.rejects({MetadataOperation{MetadataKind::Source, "long", EditMode::Add,
        {{"label", std::string(64 * 1024, 'x')}, {"sha256", std::string(64, 'b')}, {"records", "0"}}}}, "64 KiB");
    // Sources are one list, however many there are or however long they get.
    sources.clear();
    for (std::size_t index = 0; index < 4097; ++index) {
        sources.emplace_back(MetadataOperation{MetadataKind::Source, "source-" + std::to_string(index), EditMode::Add,
            {{"label", std::string(100, 'x')}, {"sha256", std::string(64, 'b')}, {"records", "0"}}});
    }
    (void)apply_operations(session.editor, sources, "Many sources");
    (void)commit_project_changes(session.original, session.editor.prepare_save("Many sources"));
    const auto saved_again = load_project(session.directory.path / "base");
    const auto table = std::ranges::find(saved_again.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    require(table != saved_again.extra_tables.end() && table->rows.size() >= 4097, "Sources weren't saved");
    require(saved_again.files.at("sources.csv").size() > 512 * 1024, "Fixture stayed under one ordinary file's size");
}

void switch_v2_atomic_lifecycle()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    Session session(testing::lifecycle_switch_project(image));
    const auto canonical = prepare_function_switch_storage_v2(session.editor.draft(), image,
        "function", testing::lifecycle_switch_detail(image));
    const auto adoption = testing::lifecycle_switch_adoption(canonical);
    const auto original_schema = session.editor.draft().schema_version;
    session.rejects(adoption, "verified image");
    require(session.editor.draft().schema_version == original_schema && session.editor.draft().required_features.empty(),
        "Failed no-image adoption promoted schema/features");
    auto final_batch = adoption;
    SymbolPatch intermediate, restored;
    intermediate.size = std::uint64_t{35}; restored.size = std::uint64_t{34};
    final_batch.emplace_back(SymbolOperation{"function", EditMode::Update, intermediate});
    final_batch.emplace_back(SymbolOperation{"function", EditMode::Update, restored});
    (void)apply_operations(session.editor, final_batch, "Adopt final v2 candidate", std::nullopt, &image);
    require(session.editor.draft().schema_version == 3
        && session.editor.draft().required_features.at("function-owned-switch-storage") == 2,
        "V2 adoption did not atomically promote schema/features");
    require(session.editor.undo() && session.editor.draft().schema_version == original_schema
        && session.editor.draft().required_features.empty(), "Undo did not restore reader compatibility");
    require(session.editor.redo() && session.editor.draft().schema_version == 3, "Redo lost v2 schema");
    const std::vector<Operation> descriptive{MetadataOperation{MetadataKind::Evidence, "note", EditMode::Add,
        {{"kind", "description"}, {"entity", ""}, {"source", "proof-source"}, {"record", "1"}, {"detail", "Unrelated note"}}}};
    require(apply_operations(session.editor, descriptive, "Unrelated descriptive edit without image").changed,
        "Unrelated descriptive edit incorrectly required image");
    TypePatch unrelated_type; unrelated_type.name = "Unrelated descriptive type";
    const std::vector<Operation> type_note{TypeOperation{"unrelated-type", EditMode::Add, unrelated_type}};
    require(apply_operations(session.editor, type_note, "Unrelated native description without image").changed,
        "Unrelated native description incorrectly required an image");
    RelocationPatch rejected; rejected.state = ReferenceState::Rejected;
    const std::vector<Operation> dependency{RelocationOperation{"entry0", EditMode::Update, rejected}};
    const auto before = files(session.original, session.editor.draft());
    bool refused = false;
    try { (void)apply_operations(session.editor, dependency, "Reject retained required slot", std::nullopt, &image); }
    catch (const ValidationError&) { refused = true; }
    require(refused && files(session.original, session.editor.draft()) == before,
        "Dependent slot edit was adopted or partially changed the candidate");
    ComparisonUnitPatch unit; unit.module_id = "module"; unit.name = "Comparison"; unit.object_path = "comparison.obj";
    unit.provenance = "proof-source:1";
    const std::vector<Operation> fold{ComparisonUnitOperation{"unit", EditMode::Add, unit}};
    (void)apply_operations(session.editor, fold, "Monotonic fold add beside v2", std::nullopt, &image);
    require(session.editor.draft().schema_version == 3, "Fold add downgraded v2 schema");
    const std::vector<Operation> removal{MetadataOperation{MetadataKind::Evidence, "switch-proof", EditMode::Remove, {}},
        RelocationOperation{"entry0", EditMode::Update, rejected}};
    (void)apply_operations(session.editor, removal, "Remove relation before dependent edit");
    // The comparison unit still needs schema 2; the removed relation took its feature with it.
    require(session.editor.draft().schema_version == 2 && session.editor.draft().required_features.empty(),
        "Removing the last switch relation kept its feature or lost the fold schema");
}

void switch_v2_cancellation_and_final_failures()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    Session session(testing::lifecycle_switch_project(image));
    auto adoption = testing::lifecycle_switch_adoption(prepare_function_switch_storage_v2(session.editor.draft(), image,
        "function", testing::lifecycle_switch_detail(image)));
    std::stop_source cancelled; cancelled.request_stop(); NativeTaskControl control; control.stop_token = cancelled.get_token();
    bool stopped = false;
    try { (void)apply_operations(session.editor, adoption, "Cancelled v2 batch", std::nullopt, &image, &control); }
    catch (const TaskCancelled&) { stopped = true; }
    require(stopped && !session.editor.is_dirty() && !session.editor.can_undo() && session.editor.draft().required_features.empty(),
        "Cancellation changed history or features");
    std::stop_source late_stop; NativeTaskControl late;
    late.stop_token = late_stop.get_token();
    late.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "draft-adopting") late_stop.request_stop();
    };
    stopped = false;
    try { (void)apply_operations(session.editor, adoption, "Cancelled at adoption fence", std::nullopt, &image, &late); }
    catch (const TaskCancelled&) { stopped = true; }
    require(stopped && !session.editor.can_undo() && session.editor.draft().required_features.empty(),
        "Final publication checkpoint allowed partial schema/history adoption");
    // Two proofs claiming one owner's storage refuse together, leaving nothing behind.
    std::vector<Operation> doubled;
    const auto proof = std::get<MetadataOperation>(adoption.front().data());
    for (std::size_t i = 0; i < 2; ++i) {
        auto row = proof; row.id = "doubled-proof-" + std::to_string(i);
        doubled.emplace_back(std::move(row));
    }
    bool doubled_refused = false;
    try { (void)apply_operations(session.editor, doubled, "Two proofs of one owner", std::nullopt, &image); }
    catch (const ValidationError&) { doubled_refused = true; }
    require(doubled_refused && !session.editor.can_undo() && session.editor.draft().required_features.empty(),
        "Two proofs of one owner were not refused atomically");
    auto invalid = adoption;
    RelocationPatch rejected; rejected.state = ReferenceState::Rejected;
    invalid.emplace_back(RelocationOperation{"entry1", EditMode::Update, rejected});
    bool refused = false;
    try { (void)apply_operations(session.editor, invalid, "Invalid final dependency", std::nullopt, &image); }
    catch (const ValidationError&) { refused = true; }
    require(refused && !session.editor.is_dirty() && session.editor.draft().required_features.empty(),
        "Invalid final batch left a root or schema upgrade");
    auto stale_detail = std::get<MetadataOperation>(adoption.front().data()).fields.at("detail");
    const std::string digest_key = "\"dependency_digest\":\"";
    const auto digest_at = stale_detail.find(digest_key);
    require(digest_at != std::string::npos, "Canonical detail lost dependency digest");
    stale_detail.replace(digest_at + digest_key.size(), 64, std::string(64, '0'));
    const auto stale = testing::lifecycle_switch_adoption(stale_detail);
    refused = false;
    try { (void)apply_operations(session.editor, stale, "Stale dependency digest", std::nullopt, &image); }
    catch (const ValidationError&) { refused = true; }
    require(refused && !session.editor.is_dirty(), "Adoption silently refreshed a stale digest");
}



void scoped_input_ownership()
{
    Session session;
    ModulePatch patch; patch.name = "Pinned module update";
    std::vector<Operation> operations{ModuleOperation{"module", EditMode::Update, patch}};
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase != "editor-copy" || progress.completed != 0) return;
        TypePatch unrelated; unrelated.name = "Must not execute";
        operations.front() = Operation{TypeOperation{"type", EditMode::Update, unrelated}};
    };
    const auto before = session.editor.retain_draft();
    require(apply_operations(session.editor, operations, "Pinned typed edit", std::nullopt, nullptr, &control).changed,
            "Progress callback changed the compiled typed operation");
    require(record(session.editor.draft().modules, "module").name == "Pinned module update"
            && record(session.editor.draft().types, "type").name == "Array",
            "Scoped execution used mutated caller-owned operations");
    require(session.editor.undo() && record(session.editor.draft().modules, "module").name == "main",
            "Pinned operation undo failed");
    require(session.editor.redo() && record(session.editor.draft().modules, "module").name == "Pinned module update",
            "Pinned operation redo failed");
    require(record(before->modules, "module").name == "main", "Pinned edit changed retained revision");

    // Two writes that cancel each other must retain the draft and both stacks.
    ModulePatch temporary; temporary.name = "temporary";
    const std::vector<Operation> cancelling{ModuleOperation{"module", EditMode::Update, temporary},
                                           ModuleOperation{"module", EditMode::Update, patch}};
    const auto current = session.editor.retain_draft();
    const auto labels = session.editor.undo_labels();
    require(!apply_operations(session.editor, cancelling, "Net no-op").changed
            && session.editor.retain_draft() == current && session.editor.undo_labels() == labels,
            "Net no-op replaced scoped draft or history");

    std::stop_source stop;
    NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
    cancelled.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "draft-adopting") stop.request_stop();
    };
    bool refused = false;
    try { (void)apply_operations(session.editor, std::span{cancelling}.first(1), "Cancelled typed update", std::nullopt, nullptr, &cancelled); }
    catch (const TaskCancelled&) { refused = true; }
    require(refused && session.editor.retain_draft() == current && session.editor.undo_labels() == labels,
            "Cancelled scoped edit changed draft or history");
}

void scoped_update_difference()
{
    const auto measure = [](std::size_t population, bool typed, bool symbol) {
        auto p = fixture();
        // Unrelated records dominate the full-difference control. Table and
        // serialization validation run outside the measured phase.
        for (std::size_t i = 0; i < population; ++i) {
            p.types.push_back({"extra-type-" + std::to_string(i), "Unrelated", 4, 4, "types/shared.toml"});
            p.symbols.push_back({"extra-symbol-" + std::to_string(i), "Extra_" + std::to_string(i), {}, {},
                                 std::nullopt, SymbolBinding::External, SymbolKind::Data});
        }
        Session session(std::move(p));
        ProjectEditor oracle(session.original);
        const auto mutation = [symbol](Project& project) {
            if (symbol) std::ranges::find(project.symbols, "symbol-left", &ProjectSymbol::id)->name = "renamed";
            else std::ranges::find(project.modules, "module", &Module::id)->name = "renamed";
        };
        require(oracle.apply("Scoped comparison", mutation), "Independent callback did not change fixture");
        std::pair<benchmark::AllocationCounts, benchmark::AllocationCounts> traffic;
        bool measuring = false;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& progress) {
            const bool difference = progress.phase == "editor-difference";
            if (!difference && progress.phase != "editor-validation") return;
            if (progress.completed == 0) { benchmark::begin_allocations(); measuring = true; return; }
            (difference ? traffic.first : traffic.second) = benchmark::end_allocations(); measuring = false;
        };
        bool changed = false;
        try {
            if (typed) {
                std::vector<Operation> ops;
                if (symbol) { SymbolPatch patch; patch.name = "renamed";
                    ops.emplace_back(SymbolOperation{"symbol-left", EditMode::Update, patch}); }
                else { ModulePatch patch; patch.name = "renamed";
                    ops.emplace_back(ModuleOperation{"module", EditMode::Update, patch}); }
                changed = apply_operations(session.editor, ops, "Scoped comparison", std::nullopt, nullptr, &control).changed;
                require(!apply_operations(session.editor, ops, "No-op").changed, "Scoped no-op changed history");
            } else changed = session.editor.apply("Scoped comparison", mutation, &control);
        } catch (...) { if (measuring) (void)benchmark::end_allocations(); throw; }
        require(changed && !measuring, "Difference measurement did not complete");
        require(files(session.original, session.editor.draft()) == files(session.original, oracle.draft()),
                "Scoped update differs from independent full callback");
        require(session.editor.undo_labels() == oracle.undo_labels(), "Scoped no-op added history");
        require(session.editor.undo() && oracle.undo(), "Scoped undo failed");
        require(files(session.original, session.editor.draft()) == files(session.original, oracle.draft()), "Scoped undo bytes differ");
        require(session.editor.redo() && oracle.redo(), "Scoped redo failed");
        require(files(session.original, session.editor.draft()) == files(session.original, oracle.draft()), "Scoped redo bytes differ");
        return traffic;
    };
    for (const bool symbol : {false, true}) {
        const auto small = measure(64, true, symbol);
        const auto large = measure(4096, true, symbol);
        const auto full_small = measure(64, false, symbol);
        const auto full = measure(4096, false, symbol);
        std::cout << (symbol ? "symbol" : "module") << " difference bytes " << small.first.requested_bytes
                  << '/' << large.first.requested_bytes << "; full control " << full.first.requested_bytes << '\n';
        // Windowed comparison keys only the changed window, so even complete callback
        // differences no longer allocate for unrelated records.
        require(full.first.requested_bytes <= full_small.first.requested_bytes + 256,
                "Callback difference allocates for unrelated records");
        require(large.first.requested_bytes < 4096 && large.first.requested_bytes <= small.first.requested_bytes + 256,
                "Typed update differences still allocate for unrelated tables");
        // The callback control validates every table; scoped validation must not grow with them.
        std::cout << (symbol ? "symbol" : "module") << " validation bytes " << small.second.requested_bytes
                  << '/' << large.second.requested_bytes << "; full control " << full.second.requested_bytes << '\n';
        require(full.second.requested_bytes > 262144, "Full validation allocation control is inactive");
        require(large.second.requested_bytes <= small.second.requested_bytes + 256
                && large.second.calls <= small.second.calls + 4,
                "Typed update validation still allocates for unrelated tables");
    }
}

// Undo/Redo of replacement-only groups replays in place with the scoped proof.
// The unavoidable full-draft copy is measured separately and subtracted.
void scoped_history_replay()
{
    const auto measure = [](std::size_t population, bool symbol) {
        auto p = fixture();
        for (std::size_t i = 0; i < population; ++i) {
            p.types.push_back({"extra-type-" + std::to_string(i), "Unrelated", 4, 4, "types/shared.toml"});
            p.symbols.push_back({"extra-symbol-" + std::to_string(i), "Extra_" + std::to_string(i), {}, {},
                                 std::nullopt, SymbolBinding::External, SymbolKind::Data});
        }
        Session session(std::move(p));
        ProjectEditor oracle(session.original);
        std::vector<Operation> ops;
        if (symbol) { SymbolPatch patch; patch.name = "renamed"; ops.emplace_back(SymbolOperation{"symbol-left", EditMode::Update, patch}); }
        else { ModulePatch patch; patch.name = "renamed"; ops.emplace_back(ModuleOperation{"module", EditMode::Update, patch}); }
        require(apply_operations(session.editor, ops, "Replay") .changed && oracle.apply("Replay", [&](Project& project) {
            if (symbol) std::ranges::find(project.symbols, "symbol-left", &ProjectSymbol::id)->name = "renamed";
            else std::ranges::find(project.modules, "module", &Module::id)->name = "renamed";
        }), "Replay fixture did not change");
        const auto retained = session.editor.retain_draft();
        const auto traffic = [](const std::function<void()>& work) {
            benchmark::begin_allocations();
            try { work(); } catch (...) { (void)benchmark::end_allocations(); throw; }
            return benchmark::end_allocations().requested_bytes;
        };
        const auto copy = traffic([&] { auto value = std::make_shared<Project>(session.editor.draft()); (void)value; });
        const auto undo = traffic([&] { require(session.editor.undo(), "Replay undo failed"); });
        require(oracle.undo() && files(session.original, session.editor.draft()) == files(session.original, oracle.draft()),
                "Scoped undo bytes differ from the callback oracle");
        const auto redo = traffic([&] { require(session.editor.redo(), "Replay redo failed"); });
        require(oracle.redo() && files(session.original, session.editor.draft()) == files(session.original, oracle.draft()),
                "Scoped redo bytes differ from the callback oracle");
        require(record(retained->symbols, "symbol-left").name == (symbol ? "renamed" : "_left")
                && record(retained->modules, "module").name == (symbol ? "main" : "renamed"),
                "Replay changed a retained revision");
        require(undo >= copy && redo >= copy, "Replay traffic omitted the draft copy");
        return std::pair{undo - copy, redo - copy};
    };
    for (const bool symbol : {false, true}) {
        const auto small = measure(64, symbol), large = measure(4096, symbol);
        std::cout << (symbol ? "symbol" : "module") << " replay bytes beyond copy undo " << small.first << '/' << large.first
                  << " redo " << small.second << '/' << large.second << '\n';
        require(large.first <= small.first + 256 && large.second <= small.second + 256,
                "Replacement replay still allocates for unrelated tables");
    }
}

// Complete validation is the oracle: the scoped proof must either decline before
// checking anything or produce exactly the same acceptance or first refusal.
std::optional<std::string> refusal(const std::function<void()>& check)
{
    try { check(); return std::nullopt; }
    catch (const ValidationError& error) { return std::string(error.what()); }
}

void scoped_validation_equivalence()
{
    const auto base = fixture();
    detail::validate_structure(base, nullptr);
    using Mutation = std::function<void(Project&)>;
    const auto module = [](std::string_view id) {
        return [id](Project& p) -> Module& { return *std::ranges::find(p.modules, id, &Module::id); };
    };
    const auto symbol = [](std::string_view id) {
        return [id](Project& p) -> ProjectSymbol& { return *std::ranges::find(p.symbols, id, &ProjectSymbol::id); };
    };
    const auto main = module("module"), old = module("old-module");
    const auto left = symbol("symbol-left"), right = symbol("symbol-right");
    struct Case {
        std::string_view label;
        Mutation mutate;
        std::vector<StableId> modules, symbols;
        bool scoped;
    };
    const std::vector<Case> cases{
        {"module rename", [&](Project& p) { main(p).name = "renamed"; }, {"module"}, {}, true},
        {"empty module name", [&](Project& p) { main(p).name.clear(); }, {"module"}, {}, true},
        {"multiline module name", [&](Project& p) { main(p).name = "a\nb"; }, {"module"}, {}, true},
        {"invalid object path", [&](Project& p) { main(p).object_path = "../escape.obj"; }, {"module"}, {}, true},
        {"later duplicate path", [&](Project& p) { main(p).object_path = "OLD.obj"; }, {"module"}, {}, true},
        {"swapped paths", [&](Project& p) { main(p).object_path = "old.obj"; old(p).object_path = "main.obj"; },
            {"module", "old-module"}, {}, true},
        {"module before symbol", [&](Project& p) { main(p).name.clear(); left(p).name.clear(); },
            {"module"}, {"symbol-left"}, true},
        {"symbol rename", [&](Project& p) { left(p).name = "_renamed"; left(p).display_name = "Renamed"; },
            {}, {"symbol-left"}, true},
        {"symbol geometry", [&](Project& p) { left(p).rva = Rva{0x1008}; left(p).size = 4; left(p).kind = SymbolKind::Function; },
            {}, {"symbol-left"}, true},
        {"invalid binding", [&](Project& p) { left(p).binding = static_cast<SymbolBinding>(99); }, {}, {"symbol-left"}, true},
        {"symbol table order", [&](Project& p) { right(p).kind = static_cast<SymbolKind>(99); left(p).name.clear(); },
            {}, {"symbol-right", "symbol-left"}, true},
        {"duplicate scope ID", [&](Project& p) { left(p).name = "_twice"; }, {}, {"symbol-left", "symbol-left"}, true},
        {"changed type", [&](Project& p) { left(p).type_id = "missing"; }, {}, {"symbol-left"}, false},
        {"changed owner", [&](Project& p) { left(p).contribution_id = "right"; }, {}, {"symbol-left"}, false},
        {"changed provenance", [&](Project& p) { left(p).provenance = "missing:1"; }, {}, {"symbol-left"}, false},
        {"changed module file", [&](Project& p) { main(p).file = "modules/other.toml"; }, {"module"}, {}, false},
        {"missing scope ID", [&](Project& p) { left(p).name = "_x"; }, {}, {"absent"}, false},
        {"inserted record", [&](Project& p) { p.types.push_back({"extra", "Extra", 4, 4, ""}); }, {"module"}, {}, false},
        {"schema change", [&](Project& p) { p.schema_version = 2; }, {"module"}, {}, false},
    };
    for (const auto& value : cases) {
        auto after = base;
        value.mutate(after);
        const detail::EditorChangeScope scope{value.modules, value.symbols};
        bool scoped = false;
        const auto narrowed = refusal([&] { scoped = detail::validate_scoped_update(base, after, scope, nullptr); });
        const auto complete = refusal([&] { detail::validate_structure(after, nullptr); });
        const bool eligible = scoped || narrowed.has_value();
        require(eligible == value.scoped,
                std::string("Unexpected scoped validation eligibility: ") + std::string(value.label));
        if (eligible) require(narrowed == complete,
            std::string("Scoped validation differs from complete validation: ") + std::string(value.label)
            + " (" + narrowed.value_or("accepted") + " / " + complete.value_or("accepted") + ")");
    }

    // Proof digests read module and symbol names; scoped validation replays them.
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    Session proof(testing::lifecycle_switch_project(image));
    auto adoption = testing::lifecycle_switch_adoption(prepare_function_switch_storage_v2(proof.editor.draft(), image,
        "function", testing::lifecycle_switch_detail(image)));
    (void)apply_operations(proof.editor, adoption, "Adopt v2 for scoped validation", std::nullopt, &image);
    const auto& adopted = proof.editor.draft();
    detail::validate_structure(adopted, nullptr);
    std::size_t active = 0;
    const StableId id = "function";
    for (const bool rename_module : {true, false}) {
        auto after = adopted;
        detail::EditorChangeScope scope;
        if (rename_module) { after.modules.front().name += " renamed"; scope.modules = {after.modules.front().id}; }
        else { std::ranges::find(after.symbols, id, &ProjectSymbol::id)->name += "_renamed"; scope.symbols = {id}; }
        bool scoped = false;
        const auto narrowed = refusal([&] { scoped = detail::validate_scoped_update(adopted, after, scope, nullptr); });
        const auto complete = refusal([&] { detail::validate_structure(after, nullptr); });
        require((scoped || narrowed) && narrowed == complete, "Scoped validation skipped a proof dependency");
        active += complete.has_value();
    }
    require(active > 0, "Proof dependency control did not refuse any rename");
    std::cout << "proof-dependent scoped refusals " << active << "/2\n";

    // Editor phases expose which path ran; callbacks never select a scope.
    const auto phases = [](const std::function<bool(const NativeTaskControl*)>& edit) {
        std::set<std::string> seen;
        NativeTaskControl control;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase.starts_with("editor-scoped-validation")) seen.emplace(progress.phase);
        };
        require(edit(&control), "Phase observation edit did not change the draft");
        return seen;
    };
    Session session;
    const auto typed = [&](Operation operation) {
        return phases([&](const NativeTaskControl* control) {
            return apply_operations(session.editor, std::vector<Operation>{operation}, "Observed", std::nullopt, nullptr, control).changed;
        });
    };
    ModulePatch module_name; module_name.name = "Observed module";
    SymbolPatch symbol_name; symbol_name.name = "_observed";
    SymbolPatch symbol_type; symbol_type.type_id = "";
    using Seen = std::set<std::string>;
    require(typed(ModuleOperation{"module", EditMode::Update, module_name}) == Seen{"editor-scoped-validation"},
            "Typed module rename did not use scoped validation");
    require(typed(SymbolOperation{"symbol-left", EditMode::Update, symbol_name}) == Seen{"editor-scoped-validation"},
            "Typed symbol rename did not use scoped validation");
    require(typed(SymbolOperation{"symbol-left", EditMode::Update, symbol_type}) == Seen{"editor-scoped-validation-fallback"},
            "Typed type change did not report its validation fallback");
    require(phases([&](const NativeTaskControl* control) {
        return session.editor.apply("Callback", [](Project& p) { p.modules.front().name = "Callback"; }, control);
    }).empty(), "Callback edit selected a validation scope");
    session.rejects({ModuleOperation{"module", EditMode::Update, ModulePatch{std::nullopt, std::string("old.obj")}}},
                    "duplicate object path");
    {
        const auto retained = session.editor.retain_draft();
        const auto labels = session.editor.undo_labels();
        std::stop_source stop;
        NativeTaskControl control; control.stop_token = stop.get_token();
        bool validating = false, observed = false;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "editor-validation") validating = progress.completed == 0;
            if (validating && progress.phase == "check-structure" && progress.completed == 0) { observed = true; stop.request_stop(); }
        };
        const std::vector<Operation> rename{ModuleOperation{"module", EditMode::Update, ModulePatch{std::string("Cancelled module")}}};
        bool cancelled = false;
        try { (void)apply_operations(session.editor, rename, "Cancelled scoped validation", std::nullopt, nullptr, &control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(observed && cancelled && session.editor.retain_draft() == retained && session.editor.undo_labels() == labels,
                "Cancelled scoped validation changed the draft or history");
        require(apply_operations(session.editor, rename, "Retried scoped validation").changed && session.editor.undo()
                && session.editor.retain_draft() != retained
                && files(session.original, session.editor.draft()) == files(session.original, *retained),
                "Retry after cancelled scoped validation failed");
    }
    require(session.editor.undo() && session.editor.undo() && session.editor.undo() && session.editor.undo()
            && files(session.original, session.editor.draft()) == files(session.original, session.original.project()),
            "Scoped validation history did not restore the original bytes");
}

} // namespace

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 2 && std::string_view(argv[1]) == "--scope-allocation-only") {
                scoped_update_difference();
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"scoped_input_ownership", scoped_input_ownership},
        {"scoped_update_difference", scoped_update_difference},
        {"scoped_validation_equivalence", scoped_validation_equivalence},
        {"scoped_history_replay", scoped_history_replay},
        {"additions_parity", additions_parity},
        {"setters_and_clears_parity", setters_and_clears_parity},
        {"allocation_parity", allocation_parity},
        {"removal_and_rebind_parity", removal_and_rebind_parity},
        {"decisions_and_derived_ids", decisions_and_derived_ids},
        {"deterministic_native_id_replay", deterministic_native_id_replay},
        {"occupied_native_and_auxiliary_ids", occupied_native_and_auxiliary_ids},
        {"native_id_order_sensitivity", native_id_order_sensitivity},
        {"required_source_and_evidence_ids", required_source_and_evidence_ids},
        {"library_module_choice", library_module_choice},
        {"atomic_failures_and_noops", atomic_failures_and_noops},
        {"module_path_rename_refuses_a_taken_path", module_path_rename_refuses_a_taken_path},
        {"conflict_gate", conflict_gate},
        {"auxiliary_rows", auxiliary_rows},
        {"auxiliary_budgets", auxiliary_budgets},
        {"switch_v2_atomic_lifecycle", switch_v2_atomic_lifecycle},
        {"switch_v2_cancellation_and_final_failures", switch_v2_cancellation_and_final_failures},
    });
}
