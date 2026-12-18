#include "diffzilla/annotations.hpp"
#include "diffzilla/seed.hpp"
#include "names_list_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/replicated.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <fstream>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

template<class T> const T& record(const std::vector<T>& values, std::string_view id)
{
    const auto found = std::ranges::find(values, id, &T::id);
    if (found == values.end()) throw std::runtime_error("Missing fixture record");
    return *found;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-edit-request-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create request test directory");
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
    project.id = "project"; project.name = "Edit request fixture";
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
    project.diagnostics = {{Severity::Warning, "old-boundary", "right", "old-module", "Retained fixture note"}};
    return project;
}

ProjectSnapshot saved(const std::filesystem::path& path, const Project& project)
{
    save_project_new(project, path);
    return load_project_snapshot(path);
}

struct Session {
    TemporaryDirectory directory;
    ProjectSnapshot original;
    ProjectEditor editor;
    explicit Session(const Project& project = fixture()) : original(saved(directory.path / "base", project)), editor(original) {}

    std::string request(std::string_view edits, std::string_view description = "Fixture request") const
    {
        return "schema_version = 1\ndescription = \"" + std::string(description)
            + "\"\nbase_digest = \"" + original.project().digest + "\"\n" + std::string(edits);
    }

    std::string apply(std::string_view text)
    {
        const auto path = directory.path / "request.toml";
        std::ofstream stream(path, std::ios::binary);
        stream.exceptions(std::ios::badbit | std::ios::failbit);
        stream.write(text.data(), static_cast<std::streamsize>(text.size()));
        stream.close();
        return apply_edit_request(editor, path);
    }

    void rejects(std::string_view text, std::string_view message = {})
    {
    ::diffzilla::test::need(true, "Refusal helper reached");
        bool rejected = false;
        try { apply(text); }
        catch (const ValidationError& error) {
            rejected = true;
            if (!message.empty()) require(std::string_view(error.what()).find(message) != std::string_view::npos,
                                          std::string("Request failed for an unexpected reason: ") + error.what());
        }
        require(rejected, "Invalid edit request was accepted");
    }

    void unchanged() const
    {
        require(record(editor.draft().symbols, "symbol-left").name == "_left", "Failed request changed a symbol");
        require(editor.draft().types.size() == 1 && editor.draft().contributions.size() == 2,
                "Failed request changed record collections");
        require(editor.draft().files == original.project().files && editor.draft().digest == original.project().digest,
                "Request changed immutable snapshot bookkeeping");
    }
};

void grouped_removal_and_reassignment()
{
    Session session;
    const auto description = session.apply(session.request(R"(
[[edit]]
op = "contribution"
id = "right"
remove = true
[[edit]]
op = "module"
id = "old-module"
remove = true
[[edit]]
op = "rebind"
id = "reference"
to = "left"
[[edit]]
op = "symbol"
id = "symbol-right"
contribution = "left"
[[edit]]
op = "contribution"
id = "left"
size = 0x40
)", "Merge allocations"));
    require(description == "Merge allocations", "Request description was not returned");
    require(session.editor.undo_labels() == std::vector<std::string>{"Merge allocations"},
            "Batch did not create exactly one undo group");
    require(session.editor.draft().modules.size() == 1 && session.editor.draft().contributions.size() == 1,
            "Grouped removal was not applied");
    require(record(session.editor.draft().symbols, "symbol-right").contribution_id == "left",
            "Grouped symbol reassignment was not applied");
    const auto& reference = session.editor.draft().references[0];
    require(reference.target_id == "anchor:left" && reference.addend == 0x20
        && reference.observed_target == Rva{0x1020}, "Rebinding lost current one-past target or observation");
    require(session.editor.draft().diagnostics.empty(), "The removed records left their diagnostic behind");
    require(session.editor.undo() && session.editor.draft().contributions.size() == 2
        && session.editor.draft().diagnostics.size() == 1, "Batch undo omitted records");
    require(session.editor.redo() && session.editor.draft().contributions.size() == 1, "Batch redo failed");
    require(session.original.project().contributions.size() == 2, "Batch changed its immutable base");
}

void allocation_operations()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "split"
id = "left"
at = 0x1010
tail = "left-tail"
[[edit]]
op = "resize"
id = "right"
end = 0x1030
[[edit]]
op = "contribution"
id = "added"
add = true
module = "module"
section = "section"
rva = 0x1030
size = 0x10
kind = "code"
[[edit]]
op = "merge"
id = "left"
with = "left-tail"
[[edit]]
op = "split-section"
id = "section"
at = 0x2000
tail = "section-tail"
name = ".data$tail"
)"));
    const auto& project = session.editor.draft();
    require(session.editor.undo_labels().size() == 1, "Allocation edits were split into several groups");
    require(record(project.contributions, "left").size == 0x20, "Splitting and merging did not restore the extent");
    require(std::ranges::find(project.contributions, "left-tail", &Contribution::id) == project.contributions.end(),
            "The merged tail survived");
    require(record(project.contributions, "right").size == 0x10, "Resize did not change the extent");
    require(record(project.contributions, "added").kind == SectionKind::Code, "The added allocation is wrong");
    require(record(project.sections, "section").end == 0x2000, "The split section kept its extent");
    require(record(project.sections, "section-tail").name == ".data$tail", "The section tail was not named");
    require(record(project.symbols, "symbol-left").contribution_id == "left", "Merging lost a symbol");
}

void allocation_refusals()
{
    Session session;
    session.rejects("[[edit]]\nop='split'\nid='left'\nat=0x1000\n", "");
    session.rejects(session.request("[[edit]]\nop='split'\nid='left'\nat=0x1000\n"), "is not inside");
    session.rejects(session.request("[[edit]]\nop='split'\nid='left'\nat=0x1006\n"), "straddles");
    session.rejects(session.request("[[edit]]\nop='split'\nid='left'\nat=0x1010\nunexpected=1\n"), "unknown field");
    session.rejects(session.request("[[edit]]\nop='split'\nid='left'\n"), "missing at");
    session.rejects(session.request("[[edit]]\nop='merge'\nid='left'\nwith='right'\n"), "different modules");
    session.rejects(session.request("[[edit]]\nop='merge'\nid='left'\n"), "missing with");
    session.rejects(session.request("[[edit]]\nop='resize'\nid='left'\n"), "requires start or end");
    session.rejects(session.request("[[edit]]\nop='resize'\nid='left'\nend=0x1004\n"), "would fall outside");
    session.rejects(session.request("[[edit]]\nop='resize'\nid='left'\nstart=0x1010\nend=0x1008\n"), "above its start");
    session.rejects(session.request("[[edit]]\nop='split-section'\nid='section'\nat=0x1010\n"),
                    "would cross its logical section");
    session.rejects(session.request(R"(
[[edit]]
op = "contribution"
id = "overlapping"
add = true
module = "module"
section = "section"
rva = 0x1010
size = 0x10
kind = "data"
)"), "would overlap");
    session.unchanged();
    session.apply(session.request(R"(
[[edit]]
op = "contribution"
id = "overlapping"
add = true
module = "module"
section = "section"
rva = 0x1010
size = 0x10
kind = "data"
deliberate = true
)"));
    require(session.editor.draft().contributions.size() == 3, "A deliberate overlap was not applied");
    require(std::ranges::any_of(check_project(session.editor.draft()), [](const Diagnostic& diagnostic) {
        return diagnostic.code == "overlapping-contributions"; }), "A deliberate overlap is not reported");
    require(session.editor.undo(), "The deliberate group is missing from history");
    session.apply(session.request("[[edit]]\nop='split-section'\nid='section'\nat=0x1010\ndeliberate=true\n"));
    require(record(session.editor.draft().sections, "section").end == 0x1010,
            "A deliberate section split was not applied");
    require(std::ranges::any_of(check_project(session.editor.draft()), [](const Diagnostic& diagnostic) {
        return diagnostic.code == "logical-boundary"; }), "A deliberate section crossing is not reported");
}

void all_add_families()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "module"
id = "added-module"
add = true
name = "Added"
object_path = "nested/added.obj"
[[edit]]
op = "section"
id = "added-section"
add = true
name = ".extra"
start = 0x3000
end = 0x4000
[[edit]]
op = "contribution"
id = "added-contribution"
add = true
module = "added-module"
section = "added-section"
rva = 0x3000
size = 0x80
kind = "bss"
alignment = 16
[[edit]]
op = "type"
id = "added-type"
add = true
kind = "opaque"
size = 16
alignment = 4
bundle = "types/added.toml"
[[edit]]
op = "symbol"
id = "added-symbol"
add = true
name = "_added"
binding = "external"
kind = "data"
contribution = "added-contribution"
rva = 0x3000
size = 16
type = "added-type"
catalog = "catalog-id"
[[edit]]
op = "relocation"
id = "added-reference"
add = true
contribution = "left"
source = 0x1008
kind = "rel32"
target = "added-symbol"
addend = -4
state = "accepted"
observed_target = 0x2ffc
)"));
    const auto& project = session.editor.draft();
    require(record(project.modules, "added-module").file.empty(), "Request invented module file bookkeeping");
    require(record(project.contributions, "added-contribution").kind == SectionKind::Bss, "Added storage kind is wrong");
    require(record(project.types, "added-type").name.empty(), "Unnamed added opaque type was renamed");
    require(record(project.symbols, "added-symbol").catalog_id == "catalog-id", "Added catalog binding was lost");
    require(record(project.references, "added-reference").addend == -4, "Added signed relocation addend was lost");
    require(session.editor.undo_labels().size() == 1, "Related additions were split into multiple groups");
}

// A mapping fix records a replicated definition (one group, a copy per module) with its own source.
void replicated_records_and_their_source()
{
    const std::string records = R"(
[[edit]]
op = "source"
id = "fix"
add = true
label = "constants fix"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
records = 3
[[edit]]
op = "replicated-group"
id = "group"
add = true
home_symbol = "symbol-left"
home = "copy-left"
linkage = "_left"
policy = "single"
provenance = "fix:1"
[[edit]]
op = "replicated-copy"
id = "copy-left"
add = true
group = "group"
symbol = "symbol-left"
unit_kind = "module"
unit = "module"
provenance = "fix:2"
[[edit]]
op = "replicated-copy"
id = "copy-right"
add = true
group = "group"
symbol = "symbol-right"
unit_kind = "module"
unit = "old-module"
provenance = "fix:3"
)";
    Session session;
    session.apply(session.request(records));
    const auto& project = session.editor.draft();
    require(project.schema_version == 3 && project.required_features.at("replicated-definitions") == 1,
            "The first replicated record promotes schema 3 and the feature");
    const auto read = replicated_definitions(project);
    require(read.groups.size() == 1 && read.groups[0].home_copy == "copy-left" &&
                read.groups[0].policy == ReplicatedPolicy::Single,
            "The group reads back with its home and policy");
    require(read.copies.size() == 2 && record(read.copies, "copy-right").module == "old-module" &&
                record(read.copies, "copy-right").start.value == 0x1020,
            "Each copy reads back in its module at its own address");
    require(session.editor.undo_labels().size() == 1, "The records are one undoable group");

    Session lone;
    lone.rejects(lone.request(records.substr(0, records.find("[[edit]]\nop = \"replicated-copy\"\nid = \"copy-right\""))),
                 "at least two unit copies");
    lone.unchanged();

    Session unsourced;
    unsourced.rejects(unsourced.request(records.substr(records.find("[[edit]]\nop = \"replicated-group\""))),
                      "provenance source");
    unsourced.unchanged();

    Session data_initializer;
    data_initializer.rejects(data_initializer.request(records + R"(
[[edit]]
op = "replicated-role"
id = "role"
add = true
copy = "copy-right"
role = "initializer"
entity = "symbol-right"
entity_kind = "symbol"
unit_kind = "module"
unit = "old-module"
provenance = "fix:3"
)"),
                             "wrong symbol kind");
    data_initializer.unchanged();
}

void optional_clears()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
contribution = ""
type = ""
catalog = ""
clear = ["rva", "size"]
[[edit]]
op = "contribution"
id = "left"
clear = ["alignment"]
[[edit]]
op = "type"
id = "type"
name = ""
clear = ["size", "alignment"]
[[edit]]
op = "relocation"
id = "reference"
clear = ["observed_target"]
)"));
    const auto& project = session.editor.draft();
    require(!record(project.symbols, "symbol-left").rva && !record(project.symbols, "symbol-left").size,
            "Optional symbol numbers were not cleared");
    require(!record(project.contributions, "left").alignment, "Contribution alignment was not cleared");
    require(!record(project.types, "type").size && !record(project.types, "type").alignment,
            "Opaque type unknown values were not retained");
    require(!project.references[0].observed_target, "Optional observation was not cleared");
}

void late_failure_rolls_back()
{
    Session session;
    session.editor.apply("Existing history", [](Project& project) { project.name = "renamed"; });
    session.editor.undo();
    const auto redo = session.editor.redo_labels();
    session.rejects(session.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
name = "_partial"
[[edit]]
op = "type"
id = "partial-type"
add = true
[[edit]]
op = "symbol"
id = "missing-id"
name = "_missing"
)"), "ID does not exist");
    session.unchanged();
    require(!session.editor.can_undo() && session.editor.redo_labels() == redo, "Failed apply changed session history");
    session.rejects(session.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
name = "_partial"
[[edit]]
op = "symbol"
id = "symbol-right"
unexpected = "late parse error"
)"), "unknown field");
    session.unchanged();
    session.rejects(session.request("[[edit]]\nop='symbol'\nid='symbol-left'\ncontribution='missing'\n"),
                    "no allocation has the identity missing");
    session.unchanged();
}

void strict_schema_and_types()
{
    Session session;
    const std::vector<std::string> edits{
        "[[edit]]\nop='symbol'\nid='symbol-left'\nrva='0x1000'\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nrva=true\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nrva=-1\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nrva=0x100000000\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nkind='code'\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nclear=['rva']\nrva=0x1000\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nclear=['name']\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nclear=['size','size']\n",
        "[[edit]]\nop='symbol'\nid='symbol-left'\nremove=true\nname='_not_allowed'\n",
        "[[edit]]\nop='type'\nid='new'\nadd=true\nremove=true\n",
        "[[edit]]\nop='type'\nid='type'\nadd=true\n",
        "[[edit]]\nop='type'\nid='type'\nremove=false\n",
        "[[edit]]\nop='type'\nid='type'\nkind='struct'\n",
        "[[edit]]\nop='module'\nid='module'\nfile='modules/other.toml'\n",
        "[[edit]]\nop='relocation'\nid='reference'\naddend=0x80000000\n",
        "[[edit]]\nop='diagnostic'\nremove=true\ncode='absent'\nentity=''\n",
        "[[edit]]\nop='source'\nid='unsupported'\n",
        "edit=[]\n",
    };
    for (const auto& edit : edits) {
        session.rejects(session.request(edit));
        session.unchanged();
        require(!session.editor.can_undo(), "Invalid request created undo history");
    }
    auto stale = session.request("[[edit]]\nop='type'\nid='type'\nname='changed'\n");
    const auto position = stale.find(session.original.project().digest);
    stale.replace(position, session.original.project().digest.size(), std::string(64, '0'));
    session.rejects(stale, "base_digest");
    auto missing = session.request("[[edit]]\nop='type'\nid='type'\n");
    const auto start = missing.find("base_digest");
    missing.erase(start, missing.find('\n', start) - start + 1);
    session.rejects(missing, "base_digest");
    session.rejects("schema_version=1\ndescription='empty'\nbase_digest='" + session.original.project().digest + "'\n");
    session.rejects(session.request("[[edit]]\nop='type'\nid='type'\n", ""), "description");
    session.rejects(session.request("[[edit]]\nop='type'\nid='type'\n", "line\\nline"), "single-line");
    session.unchanged();
}

void encoding_and_budgets()
{
    Session session;
    const auto valid = session.request("[[edit]]\nop='type'\nid='type'\nname='updated'\n");
    auto crlf = valid;
    crlf.replace(crlf.find('\n'), 1, "\r\n");
    session.rejects(crlf, "UTF-8 and LF");
    session.rejects(std::string("\xef\xbb\xbf") + valid, "BOM");
    session.rejects(valid + "#" + std::string(1, '\0') + "\n", "NUL");
    session.rejects(valid + "#" + std::string(1, static_cast<char>(0xff)) + "\n", "UTF-8");
    session.rejects(valid + "#" + std::string(64 * 1024, 'x') + "\n", "64 KiB");
    session.unchanged();
    require(!session.editor.can_undo(), "Rejected encoding or limits changed history");
    session.apply(valid + "#" + std::string(4095, 'x') + "\n");
    require(record(session.editor.draft().types, "type").name == "updated", "Valid line-budget boundary was rejected");
    // A request grows with its edits: one past the old 512 KiB file limit is read like any other.
    auto large = session.request("[[edit]]\nop='type'\nid='type'\nname='larger'\n");
    for (int line = 0; line < 9; ++line)
        large += "#" + std::string(60000, 'x') + "\n";
    require(large.size() > 512 * 1024, "Large request fixture is not past the old limit");
    session.apply(large);
    require(record(session.editor.draft().types, "type").name == "larger", "A request past 512 KiB was refused");
}

void reference_decisions()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "relocation"
id = "candidate"
add = true
contribution = "left"
source = 0x1008
kind = "dir32"
target = ""
addend = 0
state = "accepted"
[[edit]]
op = "relocation"
id = "second"
add = true
contribution = "right"
source = 0x1024
kind = "rel32"
target = "symbol-left"
addend = 0
state = "accepted"
)"));
    session.rejects(session.request("[[edit]]\nop='decide'\nmodule='old-module'\nstate='rejected'\n"), "List relocation IDs");
    session.rejects(session.request("[[edit]]\nop='decide'\nid='candidate'\nstate='unresolved'\n"), "no longer a state");
    session.rejects(session.request("[[edit]]\nop='relocation'\nid='candidate'\nstate='unresolved'\n"), "no longer a state");
    session.apply(session.request("[[edit]]\nop='decide'\nid='second'\nstate='rejected'\n"));
    require(record(session.editor.draft().references, "candidate").state == ReferenceState::Accepted,
        "Decision touched an unlisted relocation");
    session.apply(session.request("[[edit]]\nop='decide'\nunbound_only=true\nstate='rejected'\n"));
    require(record(session.editor.draft().references, "candidate").state == ReferenceState::Rejected,
        "Narrow filter did not strike out an unbound relocation");
    session.apply(session.request("[[edit]]\nop='decide'\nid=['candidate','second']\nstate='accepted'\n"));
    require(std::ranges::all_of(session.editor.draft().references, [](const auto& r) { return r.state == ReferenceState::Accepted; }),
        "Restore required a target or missed a listed relocation");
    session.rejects(session.request("[[edit]]\nop='decide'\nid='candidate'\nmodule='module'\nstate='accepted'\n"), "either an id or a filter");
    session.rejects(session.request("[[edit]]\nop='decide'\nstate='accepted'\n"), "List relocation IDs");
    session.rejects(session.request("[[edit]]\nop='decide'\nunbound_only=true\nstate='accepted'\nstart=0x1000\n"), "needs both start and end");
    session.rejects(session.request("[[edit]]\nop='decide'\nid='candidate'\nstate='decided'\n"), "unsupported state");
    session.rejects(session.request("[[edit]]\nop='decide'\nid='candidate'\n"), "missing state");
    session.rejects(session.request("[[edit]]\nop='decide'\nid='candidate'\nstate='accepted'\nwhy='x'\n"), "unknown field");
    session.rejects(session.request("[[edit]]\nop='decide'\nunbound_only=true\nstate='accepted'\ncontribution='left'\ntarget='symbol-left'\n"),
        "No relocation without a target matches");
    require(record(session.editor.draft().references, "candidate").state == ReferenceState::Accepted
        && record(session.editor.draft().references, "second").state == ReferenceState::Accepted,
        "A refused decision reached the draft");
}

void relocation_targets_validate_as_a_group()
{
    const std::string relocation = "[[edit]]\nop='relocation'\nadd=true\nid='new-field'\ncontribution='left'\nsource=0x100c\nkind='dir32'\naddend=0\ntarget='new-target'\nstate='accepted'\n";
    const std::string target = "[[edit]]\nop='symbol'\nadd=true\nid='new-target'\nname='_new'\ncontribution='left'\nrva=0x1010\nkind='data'\nbinding='external'\n";
    for (const bool field_first : {false, true}) {
        Session session;
        session.apply(session.request(field_first ? relocation + target : target + relocation));
        require(record(session.editor.draft().references, "new-field").target_id == "new-target", "Group target validation depends on operation order");
        require(session.editor.undo(), "Grouped target creation lost Undo");
        session.rejects(session.request(relocation), "missing reference target ID");
    }
}

void absolute_references()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
add = true
id = "fixed-zero"
name = "__except_list"
binding = "external"
kind = "data"
absolute_value = 0
[[edit]]
op = "relocation"
add = true
id = "fixed-reference"
contribution = "left"
source = 0x1008
kind = "dir32"
target = "fixed-zero"
addend = 0
observed_absolute_value = 0
state = "accepted"
)"));
    require(session.editor.draft().schema_version == 3
        && session.editor.draft().required_features.at("absolute-references") == 1,
        "Absolute request did not declare its required feature");
    require(record(session.editor.draft().symbols, "fixed-zero").absolute_value == 0u
        && record(session.editor.draft().references, "fixed-reference").observed_absolute_value == 0u,
        "Request lost known zero values");
    require(session.editor.undo() && session.editor.draft().schema_version == session.original.project().schema_version
        && session.editor.redo(), "Absolute request did not preserve schema and values through history");
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
add = true
id = "fixed-four"
name = "fixed_four"
binding = "external"
kind = "data"
absolute_value = 4
[[edit]]
op = "rebind"
id = "fixed-reference"
to = "fixed-four"
)"));
    require(record(session.editor.draft().references, "fixed-reference").addend == -4,
        "Request rebind lost the fixed destination");
    session.rejects(session.request(R"(
[[edit]]
op = "rebind"
id = "fixed-reference"
to = "symbol-left"
)"));
    session.rejects(session.request(R"(
[[edit]]
op = "relocation"
id = "fixed-reference"
observed_target = 0
)"));
    const auto changes = session.editor.prepare_save("Save fixed request");
    const auto committed = commit_project_changes(session.original, changes);
    const auto reloaded = load_project_snapshot(session.directory.path / "base");
    const auto& reference = record(reloaded.project().references, "fixed-reference");
    require(reference.target_id == "fixed-four" && reference.addend == -4
        && reference.observed_absolute_value == 0u && !reference.observed_target
        && record(committed.snapshot.project().symbols, "fixed-four").absolute_value == 4u,
        "Transactional request save lost the fixed domain");
}

void absolute_symbol_module()
{
    auto project = fixture();
    project.schema_version = 3;
    project.required_features["absolute-references"] = 1;
    project.symbols.push_back({"fixed", "__except_list", "", "", {}, SymbolBinding::External, SymbolKind::Data});
    project.symbols.back().absolute_value = 0;
    Session session(project);
    const auto owner = [&] { return record(session.editor.draft().symbols, "fixed").absolute_module_id; };
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
id = "fixed"
module = "old-module"
)"));
    require(owner() == "old-module", "The request did not set the defining module");
    require(session.editor.undo() && owner().empty() && session.editor.redo() && owner() == "old-module",
            "Undo and redo lost the defining module");
    const auto changes = session.editor.prepare_save("Set the defining module");
    require(std::ranges::any_of(changes.files(), [](const auto& file) { return file.path == "project.toml"; }),
            "Setting the first defining module did not change the manifest");
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
id = "fixed"
module = ""
)"));
    require(owner().empty(), "An empty module did not clear the defining module");
    require(session.editor.undo() && owner() == "old-module", "Undo did not restore the defining module");
    session.rejects(session.request(R"(
[[edit]]
op = "symbol"
id = "fixed"
module = "missing"
)"), "no module has the identity missing");
    session.rejects(session.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
module = "module"
)"), "only an absolute symbol takes a module");
    // The old form gives the module of the allocation to use instead.
    session.rejects(session.request(R"(
[[edit]]
op = "symbol"
id = "fixed"
contribution = "right"
)"), "use module = \"old-module\" instead of contribution");
    require(owner() == "old-module", "A refused request changed the defining module");
}

// A spare module with no allocations that two historical range rows still refer to; the second row is locked.
Project range_fixture()
{
    auto project = fixture();
    project.modules.push_back({"spare", "spare", "spare.obj", "modules/spare.toml"});
    project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                                    {{"map", "Synthetic map", std::string(64, 'b'), "10"}}});
    project.extra_tables.push_back({std::string(metadata_schema(MetadataKind::Range).default_path),
                                    metadata_schema(MetadataKind::Range).header,
                                    {{"range-1", "spare", "section", "0x1040", "0x1050", "false", "map", "1"},
                                     {"range-2", "spare", "section", "0x1050", "0x1060", "true", "map", "2"},
                                     {"range-3", "module", "section", "0x1000", "0x1010", "false", "map", "3"}}});
    derive_format_state(project);
    return project;
}

const std::vector<std::string>* range_row(const Project& project, std::string_view id)
{
    for (const auto& table : project.extra_tables) {
        if (!table.path.starts_with("ranges/")) continue;
        for (const auto& row : table.rows) if (row[0] == id) return &row;
    }
    return nullptr;
}

void range_records_remove_and_reassign()
{
    Session session(range_fixture());
    session.apply(session.request(R"(
[[edit]]
op = "range"
id = "range-1"
remove = true
[[edit]]
op = "range"
id = "range-2"
module = "module"
)", "Retire and reassign ranges"));
    const auto& draft = session.editor.draft();
    require(!range_row(draft, "range-1"), "The removed range row is still in the mapping");
    const auto* moved = range_row(draft, "range-2");
    require(moved && (*moved)[1] == "module", "The range row was not given to the other module");
    require((*moved)[5] == "true" && (*moved)[3] == "0x1050" && (*moved)[4] == "0x1060" && (*moved)[6] == "map",
            "Reassigning a range changed more than its module");
    require(range_row(draft, "range-3") && (*range_row(draft, "range-3"))[1] == "module", "An unrelated range changed");
    require(session.editor.undo_labels() == std::vector<std::string>{"Retire and reassign ranges"},
            "The range request is not one undo group");
    require(session.editor.undo(), "The range request cannot be undone");
    require(range_row(session.editor.draft(), "range-1") && (*range_row(session.editor.draft(), "range-2"))[1] == "spare",
            "Undo did not restore the range rows");
    require(session.editor.draft().digest == session.original.project().digest, "Undo did not restore the mapping");
    require(session.editor.redo() && !range_row(session.editor.draft(), "range-1"), "Redo did not remove the range again");
}

void range_records_clear_a_module_removal()
{
    Session session(range_fixture());
    // A request is checked as a whole, so the leftover range row is named when the group ends.
    session.rejects(session.request("[[edit]]\nop='module'\nid='spare'\nremove=true\n"),
                    "'range-1': missing mapping range owner: the historical range refers to module spare, which is not "
                    "in the mapping. The range claims no bytes; remove it or give it to another module in the same "
                    "change (edit request op = \"range\")");
    session.unchanged();
    // Order inside the group does not matter: the module can go first.
    session.apply(session.request(R"(
[[edit]]
op = "module"
id = "spare"
remove = true
[[edit]]
op = "range"
id = "range-1"
remove = true
[[edit]]
op = "range"
id = "range-2"
remove = true
)"));
    require(session.editor.undo() && session.editor.draft().modules.size() == 3, "Undo did not bring back the module");
    session.apply(session.request(R"(
[[edit]]
op = "range"
id = "range-1"
remove = true
[[edit]]
op = "range"
id = "range-2"
module = "module"
[[edit]]
op = "module"
id = "spare"
remove = true
)", "Remove the spare module"));
    require(session.editor.draft().modules.size() == 2 && std::ranges::none_of(session.editor.draft().modules,
            [](const Module& module) { return module.id == "spare"; }), "The module was not removed with its ranges");
    require(session.editor.undo() && session.editor.draft().modules.size() == 3 && range_row(session.editor.draft(), "range-1"),
            "Undo did not bring back the module and its range rows");
    // A range can go to a module that an earlier operation of the same request adds.
    session.apply(session.request(R"(
[[edit]]
op = "module"
id = "new-module"
add = true
name = "new"
object_path = "new.obj"
[[edit]]
op = "range"
id = "range-1"
module = "new-module"
)"));
    require((*range_row(session.editor.draft(), "range-1"))[1] == "new-module", "A range was not given to an added module");
}

void range_record_refusals()
{
    Session session(range_fixture());
    const auto refuses = [&](std::string_view edit, std::string_view message) {
        session.rejects(session.request(std::string("[[edit]]\nop = \"range\"\n") + std::string(edit)), message);
        session.unchanged();
        require(range_row(session.editor.draft(), "range-1") && (*range_row(session.editor.draft(), "range-1"))[1] == "spare",
                "A refused range request changed a range row");
    };
    refuses("id = \"range-x\"\nremove = true\n", "no historical range record has the ID range-x");
    refuses("id = \"symbol-left\"\nremove = true\n", "no historical range record has the ID symbol-left");
    refuses("id = \"range-1\"\nmodule = \"absent\"\n", "range range-1: no module has the identity absent");
    refuses("id = \"range-1\"\nmodule = \"spare\"\n", "range range-1 already refers to module spare; nothing to change");
    refuses("id = \"range-1\"\nremove = true\nmodule = \"module\"\n", "needs exactly one of remove = true or module");
    refuses("id = \"range-1\"\n", "needs exactly one of remove = true or module");
    refuses("id = \"range-1\"\nremove = false\n", "remove must be true when present");
    refuses("id = \"range-1\"\nmodule = \"\"\n", "module must be nonempty");
    refuses("id = \"range-1\"\nmodule = 7\n", "module must be a string");
    refuses("id = \"range-1\"\nadd = true\nmodule = \"module\"\n", "unknown field: add");
    refuses("id = \"range-1\"\nsection = \"section\"\nmodule = \"module\"\n", "unknown field: section");
    refuses("remove = true\n", "missing id");
    // Request order: a row removed earlier is gone, and a module removed earlier cannot receive one.
    refuses("id = \"range-1\"\nremove = true\n[[edit]]\nop = \"range\"\nid = \"range-1\"\nmodule = \"module\"\n",
            "no historical range record has the ID range-1");
    session.rejects(session.request(R"(
[[edit]]
op = "module"
id = "spare"
remove = true
[[edit]]
op = "range"
id = "range-3"
module = "spare"
)"), "range range-3: no module has the identity spare");
    session.unchanged();
}

} // namespace

namespace {
void split_claim_is_atomic()
{
    const auto image = parse_pe(testing::names_list_image());
    auto project = create_project(image, "Claim split fixture", "names.exe");
    const auto bss = std::ranges::find(project.sections, ".bss", &LogicalSection::name)->id;
    Session session(project);
    const auto make = [&](std::string_view edit) { return session.request(edit); };
    const auto run = [&](std::string_view edit) {
        const auto path = session.directory.path / "claim-request.toml";
        const auto request = make(edit);
        std::ofstream(path, std::ios::binary).write(request.data(), static_cast<std::streamsize>(request.size()));
        apply_edit_request(session.editor, path, &image);
    };
    const auto first = std::ranges::find(project.sections, bss, &LogicalSection::id)->start.value;
    const auto point = [](std::uint64_t n) { return std::to_string(n); };
    const auto chosen = first + 4;
    run(R"(
[[edit]]
op = "claim-group"
id = "copies"
add = true
label = "Copies"
expected_copies = 2
[[edit]]
op = "claim"
id = "copy"
add = true
)" + std::string("section = \"") + bss + "\"\nstart = " + point(first) + "\nend = " + point(first + 16) + R"(
content = "zero-bss"
reason = "Working attribution"
replica_group = "copies"
replica_slot = "second"
[[edit]]
op = "grade"
subject_kind = "claim"
subject = "copy"
axis = "identity"
grade = "inferred"
basis = "Copy hypothesis"
)");
    const auto symbol = std::string(R"(
[[edit]]
op = "symbol"
id = "new-symbol"
add = true
name = "_new"
kind = "data"
binding = "external"
size = 4
rva = )") + point(chosen) + "\n";
    try { run(symbol); require(false, "A symbol covered a live claim"); }
    catch (const ValidationError& error) {
        const std::string_view message = error.what();
        const auto hex = [](std::uint64_t value) { return std::format("0x{:x}", value); };
        // The refusal gives the exact range to pass, and the other choice of changing the claim.
        require(message.find("Claim overlaps") != std::string_view::npos && message.find("[0x") != std::string_view::npos &&
                message.find("op = \"split-claim\", id = \"copy\", ranges = [{ start = " + hex(chosen) + ", end = "
                             + hex(chosen + 4) + ", symbol = \"new-symbol\" }]") != std::string_view::npos &&
                message.find("op = \"claim\", id = \"copy\" with a start and end that leave out the symbol, or with remove = true")
                    != std::string_view::npos, error.what());
    }
    require(project_claims(session.editor.draft()).size() == 1 && session.editor.undo_labels().size() == 1,
        "A refused overlap changed the draft");
    auto stale = make(symbol);
    stale[stale.find("base_digest = \"") + 15] = 'x';
    session.rejects(stale, "stale base_digest");
    const auto split = std::string(R"(
[[edit]]
op = "split-claim"
id = "copy"
residual_ids = ["head", "tail"]
ranges = [{symbol = "new-symbol", start = )") + point(chosen) + ", end = " + point(chosen + 4) + "}]\n";
    run(split + symbol);
    const auto& draft = session.editor.draft();
    const auto claims = project_claims(draft);
    const auto origins = project_claim_origins(draft);
    require(claims.size() == 2 && origins.size() == 1 && origins.front().former_claim == "copy" &&
        origins.front().reason == "Working attribution" && origins.front().replica_slot == "second", "Split lost provenance");
    for (const auto& claim : claims)
        require(claim.reason == "Working attribution" && claim.replica_slot == "second", "Residual lost annotation");
    require(record(claims, "head").end == chosen && record(claims, "tail").start.value == chosen + 4 &&
        project_grades(draft).size() == 2, "Split did not preserve residual geometry and identity");
    require(session.editor.undo() && project_claims(session.editor.draft()).front().id == "copy" &&
        project_claim_origins(session.editor.draft()).empty(), "Undo did not restore the original claim");

}
// A symbol that starts before a claim and runs into it takes the claim's bytes with its extent clipped to the claim.
void split_claim_clips_the_symbol_to_the_claim()
{
    const auto image = parse_pe(testing::names_list_image());
    auto project = create_project(image, "Claim split fixture", "names.exe");
    const auto bss = std::ranges::find(project.sections, ".bss", &LogicalSection::name)->id;
    const auto first = std::ranges::find(project.sections, bss, &LogicalSection::id)->start.value;
    Session session(project);
    const auto run = [&](std::string_view edit) {
        const auto path = session.directory.path / "claim-request.toml";
        const auto request = session.request(edit);
        std::ofstream(path, std::ios::binary).write(request.data(), static_cast<std::streamsize>(request.size()));
        apply_edit_request(session.editor, path, &image);
    };
    const auto point = [](std::uint64_t n) { return std::to_string(n); };
    const auto hex = [](std::uint64_t n) { return std::format("0x{:x}", n); };
    run("[[edit]]\nop = \"claim\"\nid = \"later\"\nadd = true\nsection = \"" + bss + "\"\nstart = " + point(first + 8)
        + "\nend = " + point(first + 24) + "\ncontent = \"zero-bss\"\nreason = \"Working attribution\"\n");
    // The symbol covers [first + 4, first + 12): four bytes before the claim and four inside it.
    const auto symbol = "[[edit]]\nop = \"symbol\"\nid = \"early\"\nadd = true\nname = \"_early\"\nkind = \"data\"\n"
        "binding = \"external\"\nsize = 8\nrva = " + point(first + 4) + "\n";
    const auto split = [&](std::uint64_t start, std::uint64_t end) {
        return "[[edit]]\nop = \"split-claim\"\nid = \"later\"\nranges = [{symbol = \"early\", start = " + point(start)
            + ", end = " + point(end) + "}]\n";
    };
    const auto refused = [&](std::string_view edit, std::string_view expected) {
        try { run(edit); require(false, "A refused split was accepted"); }
        catch (const ValidationError& error) {
            require(std::string_view(error.what()).find(expected) != std::string_view::npos, error.what());
        }
        require(project_claims(session.editor.draft()).size() == 1, "A refused split changed the draft");
    };
    const auto range = "ranges = [{ start = " + hex(first + 8) + ", end = " + hex(first + 12) + ", symbol = \"early\" }]";
    refused(symbol, range);
    // The whole extent is no longer what a split takes: the refusal gives the clipped range.
    refused(split(first + 4, first + 12) + symbol, "Split subranges must be disjoint and inside claim later");
    refused(split(first + 8, first + 16) + symbol, "Pass that range for the symbol");
    refused(split(first + 8, first + 16) + symbol, "in [" + hex(first + 8) + ", " + hex(first + 12) + ")");
    run(split(first + 8, first + 12) + symbol);
    const auto claims = project_claims(session.editor.draft());
    const auto origins = project_claim_origins(session.editor.draft());
    require(claims.size() == 1 && claims.front().start.value == first + 12 && claims.front().end == first + 24
        && origins.size() == 1 && origins.front().symbol == "early" && origins.front().start.value == first + 8
        && origins.front().end == first + 12, "The split did not give the symbol the claim's first four bytes");
    // An allocation edit given the claim's ID says how claims are edited.
    const auto rest = claims.front().id;
    const auto claim_edit = "op = \"claim\", id = \"" + rest + "\" and a new start and end, or with remove = true";
    for (const auto& edit : {"[[edit]]\nop = \"resize\"\nid = \"" + rest + "\"\nend = " + point(first + 28) + "\n",
                             "[[edit]]\nop = \"contribution\"\nid = \"" + rest + "\"\nalignment = 4\n",
                             "[[edit]]\nop = \"contribution\"\nid = \"" + rest + "\"\nremove = true\n"}) {
        try { run(edit); require(false, "An allocation edit took a claim's ID"); }
        catch (const ValidationError& error) {
            const std::string_view text = error.what();
            require(text.find("ID does not exist: " + rest + ". " + rest + " is a claim, not an allocation") != std::string_view::npos
                && text.find(claim_edit) != std::string_view::npos, error.what());
        }
    }
    try { run("[[edit]]\nop = \"resize\"\nid = \"nothing\"\nend = " + point(first + 28) + "\n"); require(false, "An unknown ID was resized"); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find("is a claim") == std::string_view::npos, error.what());
    }
}

// grow = true lets a size run past the allocation over free bytes, in the same request.
void symbol_size_grows_its_allocation()
{
    Session session;
    session.apply(session.request(R"(
[[edit]]
op = "symbol"
id = "symbol-right"
size = 0x30
grow = true
)"));
    require(record(session.editor.draft().contributions, "right").size == 0x30
            && record(session.editor.draft().symbols, "symbol-right").size == 0x30u, "grow did not grow the allocation");
    Session refused;
    refused.rejects(refused.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
size = 0x24
grow = true
)"), "Cannot grow the allocation: The next 4 bytes belong to module old.");
    refused.unchanged();
    refused.rejects(refused.request(R"(
[[edit]]
op = "symbol"
id = "symbol-left"
name = "_renamed"
grow = true
)"), "grow needs a symbol update that sets size");
}

// Without grow, a size that ends past the symbol's allocation is refused, as the Inspector refuses it.
void symbol_size_past_allocation_needs_grow()
{
    // symbol-left sits at 0x1000 in allocation left, which ends at 0x1020 (VA 0x401020).
    const auto past = std::string("Symbol _left would end at VA 0x401024, past its allocation left, which ends at VA 0x401020. "
                                  "Set a smaller size, or add grow = true to grow the allocation.");
    Session session;
    session.rejects(session.request("[[edit]]\nop = \"symbol\"\nid = \"symbol-left\"\nsize = 0x24\n"), past);
    session.unchanged();
    // A symbol add with an allocation is checked the same way.
    session.rejects(session.request("[[edit]]\nop = \"symbol\"\nid = \"added\"\nadd = true\nname = \"_added\"\nbinding = \"external\"\nkind = \"data\"\n"
                                    "contribution = \"left\"\nrva = 0x1018\nsize = 0x10\n"),
                    "Symbol _added would end at VA 0x401028, past its allocation left, which ends at VA 0x401020.");
    session.unchanged();
    // Sizes that fit, a size of 0 at the end, and a rename of a symbol that is not resized are accepted.
    session.apply(session.request("[[edit]]\nop = \"symbol\"\nid = \"symbol-left\"\nsize = 0x10\n"
                                  "[[edit]]\nop = \"symbol\"\nid = \"symbol-left\"\nsize = 0x20\n"
                                  "[[edit]]\nop = \"symbol\"\nid = \"symbol-left\"\nname = \"_renamed\"\n"
                                  "[[edit]]\nop = \"symbol\"\nid = \"added\"\nadd = true\nname = \"_added\"\nbinding = \"external\"\nkind = \"data\"\n"
                                  "contribution = \"left\"\nrva = 0x1020\nsize = 0\n"));
    require(record(session.editor.draft().symbols, "symbol-left").size == 0x20u
            && record(session.editor.draft().symbols, "symbol-left").name == "_renamed", "A fitting size was refused");
    // A symbol without an allocation has nothing to run past.
    Project unowned = fixture();
    unowned.symbols.push_back({"loose", "_loose", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Data, 4});
    Session loose(unowned);
    loose.apply(loose.request("[[edit]]\nop = \"symbol\"\nid = \"loose\"\nsize = 0x1000\n"));
    require(record(loose.editor.draft().symbols, "loose").size == 0x1000u, "A symbol without an allocation was refused");
    // An allocation resized earlier in the same request makes room.
    Session resized;
    resized.apply(resized.request("[[edit]]\nop = \"resize\"\nid = \"right\"\nend = 0x1060\n"
                                  "[[edit]]\nop = \"symbol\"\nid = \"symbol-right\"\nsize = 0x40\n"));
    require(record(resized.editor.draft().symbols, "symbol-right").size == 0x40u, "A size after a resize was refused");
    // Order matters: the same two edits the other way round are refused.
    Session late;
    late.rejects(late.request("[[edit]]\nop = \"symbol\"\nid = \"symbol-right\"\nsize = 0x40\n"
                              "[[edit]]\nop = \"resize\"\nid = \"right\"\nend = 0x1060\n"),
                 "Symbol _right would end at VA 0x401060, past its allocation right, which ends at VA 0x401040.");
    late.unchanged();
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"split_claim_is_atomic", split_claim_is_atomic},
        {"split_claim_clips_the_symbol_to_the_claim", split_claim_clips_the_symbol_to_the_claim},
        {"symbol_size_grows_its_allocation", symbol_size_grows_its_allocation},
        {"symbol_size_past_allocation_needs_grow", symbol_size_past_allocation_needs_grow},
        {"absolute_references", absolute_references},
        {"absolute_symbol_module", absolute_symbol_module},
        {"relocation_targets_validate_as_a_group", relocation_targets_validate_as_a_group},
        {"grouped_removal_and_reassignment", grouped_removal_and_reassignment},
        {"reference_decisions", reference_decisions},
        {"allocation_operations", allocation_operations},
        {"allocation_refusals", allocation_refusals},
        {"all_add_families", all_add_families},
        {"replicated_records_and_their_source", replicated_records_and_their_source},
        {"optional_clears", optional_clears},
        {"late_failure_rolls_back", late_failure_rolls_back},
        {"strict_schema_and_types", strict_schema_and_types},
        {"encoding_and_budgets", encoding_and_budgets},
        {"range_records_remove_and_reassign", range_records_remove_and_reassign},
        {"range_records_clear_a_module_removal", range_records_clear_a_module_removal},
        {"range_record_refusals", range_record_refusals},
    });
}
