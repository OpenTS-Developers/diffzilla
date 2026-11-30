#include "diffzilla/allocation.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/seed.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace fs = std::filesystem;

const std::string image_sha(64, 'b');

using ::diffzilla::test::require;

template<class Function>
void rejects(Function&& function, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("unexpected diagnostic: ") + error.what());
        return;
    }
    throw std::runtime_error("expected a refusal containing: " + std::string(message));
}

template<class T> const T& record(const std::vector<T>& values, std::string_view id)
{
    const auto found = std::ranges::find(values, id, &T::id);
    require(found != values.end(), "missing record " + std::string(id));
    return *found;
}

template<class T> bool has(const std::vector<T>& values, std::string_view id)
{
    return std::ranges::find(values, id, &T::id) != values.end();
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-symbol-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

const std::vector<std::string>& row_of(const Project& project, std::string_view prefix, std::string_view id)
{
    for (const auto& table : project.extra_tables) {
        if (!table.path.starts_with(prefix)) continue;
        for (const auto& row : table.rows) if (!row.empty() && row[0] == id) return row;
    }
    throw std::runtime_error("missing auxiliary row " + std::string(id));
}

Project fixture()
{
    Project project;
    project.id = "project";
    project.name = "Symbol fixture";
    project.image = {"image", "fixture.exe", image_sha, 0x400000, 0x4000};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200},
                        {"data", ".data", Rva{0x2000}, 0x2200}};
    project.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                       {"other", "Other", "other.obj", "modules/other.toml"}};
    project.contributions = {
        {"c-code", "main", "text", Rva{0x1000}, 0x40, SectionKind::Code, 4},
        {"c-next", "main", "text", Rva{0x1040}, 0x20, SectionKind::Code, 4},
        {"c-other", "other", "text", Rva{0x1100}, 0x20, SectionKind::Code, 4},
        {"c-array", "main", "data", Rva{0x2000}, 0x40, SectionKind::Data, 16}};
    project.symbols = {
        {"s-entry", "_entry", {}, "c-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
        {"s-local", "_local", {}, "c-code", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Function},
        {"s-array", "_array", {}, "c-array", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 0x40, "t-array"},
        {"s-import", "__imp__Sleep", {}, {}, Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, 4}};
    project.references = {
        {"r-cross", "c-other", Rva{0x1104}, RelocationKind::Dir32, "s-entry", 0, Rva{0x1000}},
        {"r-inherited", "c-other", Rva{0x1108}, RelocationKind::Dir32, "s-local", 0, Rva{0x1010}},
        {"r-rejected", "c-other", Rva{0x110c}, RelocationKind::Dir32, "s-array", 0, Rva{0x2000},
         ReferenceState::Rejected}};
    project.types = {{"t-array", "ArrayBytes", 0x40, 16, "types/core.toml"}};
    project.diagnostics = {{Severity::Warning, "note", "s-array", "main", "Retained symbol note"}};
    project.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "fixture.json", image_sha, "4"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
         {{"e-array", "legacy-name-row", "s-array", "source", "1", "0x402000"}}},
        {"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
         {{"a-array", "s-array", "array_label", "source", "2"}}}};
    validate_structure(project);
    return project;
}

void creates_symbols_with_derived_identities()
{
    auto project = fixture();
    const auto derived = create_symbol(project, {{}, "_middle", {}, "c-code", Rva{0x1020},
                                                 SymbolBinding::Local, SymbolKind::Function});
    require(derived == derived_id(image_sha, "symbol", "_middle:0x1020"), "a created symbol has an undocumented identity");
    require(record(project.symbols, derived).name == "_middle", "the created symbol did not reach the project");

    const auto again = create_symbol(project, {{}, "_middle", {}, "c-code", Rva{0x1020},
                                               SymbolBinding::Local, SymbolKind::Function});
    require(again == derived_id(image_sha, "symbol", "_middle:0x1020#2"), "a collision did not rederive the identity");

    const auto unowned = create_symbol(project, {{}, "__imp__Beep", {}, {}, Rva{0x2104},
                                                 SymbolBinding::External, SymbolKind::Data, 4});
    require(unowned == derived_id(image_sha, "symbol", "__imp__Beep:0x2104"), "an unowned symbol has a different key");
    require(record(project.symbols, unowned).contribution_id.empty(), "an external symbol gained an owner");

    const auto addressless = create_symbol(project, {{}, "_absent", {}, {}, {},
                                                     SymbolBinding::External, SymbolKind::Data});
    require(addressless == derived_id(image_sha, "symbol", "_absent"), "an address-free symbol keys on more than its name");

    const auto supplied = create_symbol(project, {"s-supplied", "_supplied", {}, "c-next", Rva{0x1040},
                                                  SymbolBinding::External, SymbolKind::Function});
    require(supplied == "s-supplied", "a supplied identity was replaced");
    rejects([&] {
        (void)create_symbol(project, {"s-entry", "_again", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    }, "already in use");
    validate_structure(project);
}

void refuses_a_symbol_outside_its_allocation()
{
    auto project = fixture();
    rejects([&] { (void)create_symbol(project, {{}, "", {}, {}, {}, SymbolBinding::External, SymbolKind::Data}); },
            "needs a name");
    rejects([&] {
        (void)create_symbol(project, {{}, "two\nlines", {}, {}, {}, SymbolBinding::External, SymbolKind::Data});
    }, "without line breaks");
    rejects([&] {
        (void)create_symbol(project, {{}, "_stray", {}, "missing", Rva{0x1000}, SymbolBinding::External, SymbolKind::Data});
    }, "no allocation has the identity missing");
    rejects([&] {
        (void)create_symbol(project, {{}, "_typed", {}, {}, {}, SymbolBinding::External, SymbolKind::Data, {}, "missing"});
    }, "no type has the identity missing");
    rejects([&] {
        (void)create_symbol(project, {{}, "_nowhere", {}, "c-code", {}, SymbolBinding::External, SymbolKind::Function});
    }, "needs an address");
    rejects([&] {
        (void)create_symbol(project, {{}, "_before", {}, "c-code", Rva{0xff0}, SymbolBinding::External, SymbolKind::Function});
    }, "0xff0 is outside 0x1000..0x1040");
    rejects([&] {
        (void)create_symbol(project, {{}, "_after", {}, "c-code", Rva{0x1041}, SymbolBinding::External, SymbolKind::Function});
    }, "0x1041 is outside 0x1000..0x1040");

    const auto one_past = create_symbol(project, {{}, "_code_end", {}, "c-code", Rva{0x1040},
                                                  SymbolBinding::External, SymbolKind::Data});
    require(record(project.symbols, one_past).rva == Rva{0x1040}, "a one-past symbol was refused");
    require(project.symbols.size() == 5, "a refusal added a symbol");
    validate_structure(project);
}

void changes_a_symbol_and_keeps_its_identity()
{
    auto project = fixture();
    auto renamed = record(project.symbols, "s-entry");
    renamed.name = "_start";
    renamed.display_name = "start of the program";
    renamed.size = 0x40;
    update_symbol(project, renamed);
    require(record(project.symbols, "s-entry").name == "_start" && record(project.symbols, "s-entry").size == 0x40,
            "the rename did not reach the project");
    require(project.references[0].target_id == "s-entry", "renaming disturbed a binding");

    auto moved = record(project.symbols, "s-array");
    moved.contribution_id = "c-code";
    moved.rva = Rva{0x1020};
    update_symbol(project, moved);
    require(record(project.symbols, "s-array").contribution_id == "c-code", "the symbol did not move");

    auto cleared = record(project.symbols, "s-array");
    cleared.contribution_id.clear();
    cleared.rva.reset();
    update_symbol(project, cleared);
    require(!record(project.symbols, "s-array").rva, "clearing an address and its owner was refused");

    auto stray = record(project.symbols, "s-import");
    stray.contribution_id = "c-code";
    rejects([&] { update_symbol(project, stray); }, "0x2100 is outside 0x1000..0x1040");
    auto unknown = record(project.symbols, "s-import");
    unknown.id = "s-absent";
    rejects([&] { update_symbol(project, unknown); }, "no symbol has the identity s-absent");
    require(record(project.symbols, "s-import").contribution_id.empty(), "a refused change reached the project");
    validate_structure(project);
}

void refuses_a_local_binding_that_strands_references()
{
    auto project = fixture();
    auto local = record(project.symbols, "s-entry");
    local.binding = SymbolBinding::Local;
    rejects([&] { update_symbol(project, local); }, "1 accepted references outside its module");
    require(record(project.symbols, "s-entry").binding == SymbolBinding::External, "the refused binding was applied");

    auto rejected_only = record(project.symbols, "s-array");
    rejected_only.binding = SymbolBinding::Local;
    update_symbol(project, rejected_only);
    require(record(project.symbols, "s-array").binding == SymbolBinding::Local,
            "a rejected reference blocked a local binding");

    // The fixture already strands r-inherited; an unrelated edit must not answer for it.
    auto inherited = record(project.symbols, "s-local");
    inherited.name = "_local_renamed";
    update_symbol(project, inherited);
    require(record(project.symbols, "s-local").name == "_local_renamed", "an inherited conflict blocked a rename");

    auto unowned = record(project.symbols, "s-import");
    unowned.binding = SymbolBinding::Local;
    update_symbol(project, unowned);
    require(record(project.symbols, "s-import").binding == SymbolBinding::Local,
            "an unreferenced symbol cannot become local");
    validate_structure(project);
}

void removals_release_their_records()
{
    auto project = fixture();
    rejects([&] { remove_symbol(project, "s-entry"); }, "1 references are bound to s-entry");
    rejects([&] { remove_symbol(project, "s-absent"); }, "no symbol has the identity s-absent");

    std::erase_if(project.references, [](const ProjectReference& reference) { return reference.id == "r-rejected"; });
    remove_symbol(project, "s-array");
    require(!has(project.symbols, "s-array"), "the symbol survived its removal");
    require(project.diagnostics.empty(), "the removal kept a diagnostic naming the symbol");
    require(row_of(project, "evidence/", "e-array")[2].empty() && row_of(project, "evidence/", "e-array")[5] == "0x402000",
            "the evidence row lost more than its entity");
    require(row_of(project, "aliases/", "a-array")[1].empty() && row_of(project, "aliases/", "a-array")[2] == "array_label",
            "the alias row lost its observed name");
    validate_structure(project);
}

void symbol_edits_survive_an_edit_group()
{
    Temporary temporary;
    const auto directory = temporary.path / "project";
    save_project_new(fixture(), directory);
    ProjectEditor editor(load_project_snapshot(directory));
    const auto before = editor.draft().symbols.size();

    std::string created;
    require(editor.apply("Define a function", [&](Project& draft) {
        created = create_symbol(draft, {{}, "_helper", {}, "c-next", Rva{0x1040},
                                        SymbolBinding::Local, SymbolKind::Function});
    }), "the group changed nothing");
    require(editor.draft().symbols.size() == before + 1 && editor.is_dirty(), "the creation did not reach the draft");

    rejects([&] {
        editor.apply("Refused move", [](Project& draft) {
            auto moved = record(draft.symbols, "s-import");
            moved.contribution_id = "c-array";
            update_symbol(draft, moved);
        });
    }, "is outside");
    require(editor.draft().symbols.size() == before + 1
            && editor.undo_labels() == std::vector<std::string>{"Define a function"},
            "a refusal changed the draft or its history");

    require(editor.undo() && editor.draft().symbols.size() == before, "undo did not restore the symbols");
    require(!has(editor.draft().symbols, created) && !editor.is_dirty(), "undo left the created symbol behind");
    require(editor.redo() && has(editor.draft().symbols, created), "redo did not repeat the creation");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"creates_symbols_with_derived_identities", creates_symbols_with_derived_identities},
        {"refuses_a_symbol_outside_its_allocation", refuses_a_symbol_outside_its_allocation},
        {"changes_a_symbol_and_keeps_its_identity", changes_a_symbol_and_keeps_its_identity},
        {"refuses_a_local_binding_that_strands_references", refuses_a_local_binding_that_strands_references},
        {"removals_release_their_records", removals_release_their_records},
        {"symbol_edits_survive_an_edit_group", symbol_edits_survive_an_edit_group},
    });
}
