#include "create_module_fixture.hpp"
#include "create_module.hpp"
#include "diff_image_mode.hpp"
#include "output_reads.hpp"
#include "diffzilla/service.hpp"
#include "diffzilla/fold.hpp"
#include "synthetic_pe.hpp"
#include "names_list_fixture.hpp"
#include "claim_fixture.hpp"
#include "discovery_fixture.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "../src/rpc_codec.hpp"
#include "../src/portable_path.hpp"
#include "../src/project_transaction.hpp"
#include "../src/switch_storage_budget.hpp"
#include "../src/switch_storage_key.hpp"
#include "../src/switch_storage_v2.hpp"
#include "../src/data_view.hpp"

#include <algorithm>
#include <tuple>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <optional>
#include <fstream>
#include <functional>
#include <latch>
#include <mutex>
#include <set>
#include <iostream>
#include <map>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <cstring>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace diffzilla;
namespace fs = std::filesystem;
using rpc::Json;

void require(bool condition, std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

template<class F> void refuses(F&& function, ServiceErrorCode code)
{
    bool rejected = false;
    try { function(); }
    catch (const ServiceError& error) { rejected = true; require(error.code() == code, error.what()); }
    require(rejected, "Expected service refusal did not occur");
}

template<class T> const T& record(const std::vector<T>& rows, std::string_view id)
{
    const auto found = std::ranges::find(rows, id, &T::id);
    if (found == rows.end()) throw std::runtime_error("Missing service fixture record");
    return *found;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = fs::temp_directory_path()
                / ("diffzilla-service-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (fs::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create service fixture directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    fs::path path;
};

void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream stream(path, std::ios::binary);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

class ReleaseLatch {
public:
    explicit ReleaseLatch(std::latch& value) : latch_(&value) {}
    ~ReleaseLatch() { release(); }
    void release() { if (auto* value = std::exchange(latch_, nullptr)) value->count_down(); }
private:
    std::latch* latch_;
};

struct Fixture {
    TemporaryDirectory directory;
    fs::path project_path, image_path;
    explicit Fixture(const std::function<void(Project&)>& change = {})
        : project_path(directory.path / "project"), image_path(directory.path / "image.exe")
    {
        const auto bytes = testing::SyntheticPe{}.build();
        write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
        const auto image = parse_pe(bytes);
        Project project;
        project.id = "project"; project.name = "Service fixture";
        project.image = {"image", "synthetic.exe", image.sha256(), image.image_base(), image.image_size()};
        project.sections = {{"section", ".data", Rva{0x3000}, 0x3200}};
        project.modules = {{"module", "main", "main.obj", "modules/main.toml"}};
        project.contributions = {
            {"left", "module", "section", Rva{0x3000}, 0x20, SectionKind::Data, 4},
            {"right", "module", "section", Rva{0x3040}, 0x20, SectionKind::Data, 4}
        };
        project.types = {{"type", "Array", 4, 4, "types/shared.toml"}};
        project.symbols = {
            {"a", "_a", "", "left", Rva{0x3000}, SymbolBinding::External, SymbolKind::Data, 4, "type"},
            {"b", "_b", "", "right", Rva{0x3040}, SymbolBinding::External, SymbolKind::Data, 4, "type"}
        };
        project.references = {
            {"ref-a", "left", Rva{0x3004}, RelocationKind::Dir32, "b", 0, {}, ReferenceState::Accepted},
            {"ref-b", "left", Rva{0x3008}, RelocationKind::Dir32, "a", 0, {}, ReferenceState::Accepted}
        };
        if (change) change(project);
        save_project_new(project, project_path);
    }
    ServiceRoots roots() const { return {{directory.path}, {directory.path}, {directory.path}}; }
    ProjectInfo open(MappingService& service) const { return service.open_project(project_path, image_path); }
};

struct FunctionFixture {
    TemporaryDirectory directory;
    fs::path project_path = directory.path / "project", image_path = directory.path / "image.exe";
    explicit FunctionFixture(std::vector<std::byte> bytes = testing::switch_bytes())
    {
        write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
        save_project_new(testing::discovery_project(parse_pe(bytes)), project_path);
    }
    ServiceRoots roots() const { return {{directory.path}, {directory.path}, {directory.path}}; }
    ProjectInfo open(MappingService& service) const { return service.open_project(project_path, image_path); }
};
FunctionReview function_review(std::string name = "switch_function")
{
    FunctionReview result; result.name = std::move(name); result.module_id = "module"; result.section_id = "text";
    return result;
}
std::vector<Operation> module_name(std::string name)
{
    ModulePatch patch; patch.name = std::move(name); return {ModuleOperation{"module", EditMode::Update, patch}};
}
void same_draft(const DraftInfo& before, const DraftInfo& after)
{
    require(before.generation == after.generation && before.dirty == after.dirty && before.undo == after.undo
        && before.redo == after.redo && before.base_digest == after.base_digest, "Rejected function work changed draft/history");
}

std::vector<Operation> rename(std::string_view id, std::string_view name)
{
    SymbolPatch patch; patch.name = name;
    return {SymbolOperation{std::string(id), EditMode::Update, patch}};
}
DraftInfo apply(MappingService& service, DraftInfo draft, const std::vector<Operation>& operations)
{
    return service.apply(draft.handle, draft.generation, operations, "Fixture edit").draft;
}
CommitRequest request(DraftInfo draft, std::string id)
{
    return {draft.handle, draft.generation, std::move(id), "Save fixture edit"};
}
void library_list_uses_service_loader() {
    Fixture fixture;fs::create_directories(fixture.project_path/".local");write(fixture.project_path/"diff.toml","library_paths=['shared.lib']\n");write(fixture.project_path/".local/diff.toml","library_paths=['machine.lib']\n");
    MappingService service(fixture.roots());const auto opened=fixture.open(service);
    const auto snapshot=service.get_saved_snapshot(opened.snapshot.handle);const auto& c=snapshot.project().diff_configuration;
    require(c.library_paths().size()==1 && c.library_paths().front()=="machine.lib","Service bypassed the common settings loader for libraries");
}

void local_settings_are_kept_by_service()
{
    Fixture fixture;
    fs::create_directories(fixture.project_path / ".local");
    const std::string local = "schema_version=1\nrebuilt_root='../machine'\n[criteria]\nstorage=false\n";
    write(fixture.project_path / ".local/diff.toml", local);
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    require(service.get_saved_snapshot(opened.snapshot.handle).project().diff_configuration.local_text() == local,
        "Service loader lost local settings");
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_local_kept"));
    const auto saved = service.commit(opened.handle, request(draft, "local-kept"));
    require(saved.status == OperationStatus::Committed && load_project(fixture.project_path).diff_configuration.local_text() == local,
        "Service mapping save lost local layer");
    write(fixture.project_path / ".local/diff.toml", "schema_version=1\nrebuilt_root='../other-machine'\n");
    const auto refreshed = service.refresh(opened.handle);
    require(service.get_saved_snapshot(refreshed.handle).project().diff_configuration.rebuilt_root() == "../other-machine",
        "Service refresh ignored local-only change");
}

void external_commit(const Fixture& fixture, const std::vector<Operation>& operations)
{
    ProjectEditor editor(load_project_snapshot(fixture.project_path));
    (void)apply_operations(editor, operations, "External native edit");
    const auto changes = editor.prepare_save("External native save");
    const auto saved = commit_project_changes(editor.base(), changes);
    editor.mark_saved(saved.snapshot);
}

void independent_same_partition_commits()
{
    Fixture fixture;
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    const auto base = service.get_saved_snapshot(opened.snapshot.handle);
    require(record(base.project().symbols, "a").rva.has_value(), "Fixture symbol has no address");
    std::size_t symbol_files = 0;
    for (const auto& [path, bytes] : base.project().files) if (path.starts_with("symbols/")) ++symbol_files;
    require(symbol_files == 1, "Concurrency fixture symbols are not in one CSV partition");
    auto first = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_first"));
    auto second = apply(service, service.begin_draft(opened.snapshot.handle), rename("b", "_second"));
    std::barrier start(3);
    std::optional<CommitResult> first_result, second_result;
    std::exception_ptr first_error, second_error;
    std::thread left([&] {
        start.arrive_and_wait();
        try { first_result = service.commit(opened.handle, request(first, "parallel-a")); }
        catch (...) { first_error = std::current_exception(); }
    });
    std::thread right([&] {
        start.arrive_and_wait();
        try { second_result = service.commit(opened.handle, request(second, "parallel-b")); }
        catch (...) { second_error = std::current_exception(); }
    });
    start.arrive_and_wait(); left.join(); right.join();
    if (first_error) std::rethrow_exception(first_error);
    if (second_error) std::rethrow_exception(second_error);
    require(first_result && second_result && first_result->status == OperationStatus::Committed
        && second_result->status == OperationStatus::Committed, "Independent commits were not both saved");
    const auto current = load_project(fixture.project_path);
    require(record(current.symbols, "a").name == "_first" && record(current.symbols, "b").name == "_second",
        "Semantic merge lost a same-partition symbol update");
    require(record(base.project().symbols, "a").name == "_a", "Pinned base snapshot was changed");
    const auto history = service.history(opened.handle);
    require(history.total == 2 && history.entries.size() == 2, "Verified history omitted a service commit");
    require(service.receipt(opened.handle, first_result->receipt_id).after_digest() == first_result->after_digest,
        "Receipt read did not verify the publication digest");
}

void independent_client_aliases()
{
    Fixture fixture;
    MappingService service(fixture.roots());
    const auto first = fixture.open(service), second = fixture.open(service);
    require(first.handle != second.handle, "Two clients received the same project alias");
    require(service.get_image(first.snapshot.handle) == service.get_image(second.snapshot.handle),
        "Verified images were not shared between project aliases");
    const auto view = service.open_view(second.snapshot.handle);
    auto draft = apply(service, service.begin_draft(second.snapshot.handle), rename("b", "_client_b"));
    service.close_project(first.handle);
    refuses([&] { (void)service.pin(first.handle); }, ServiceErrorCode::InvalidHandle);
    { auto context = service.read(view); require(record(context.project().symbols, "b").name == "_b", "Closing client A changed client B's view"); }
    require(service.draft_info(draft.handle).generation == draft.generation, "Closing client A invalidated client B's draft");
    const auto committed = service.commit(second.handle, request(draft, "client-b"));
    require(committed.status == OperationStatus::Committed, "Closing client A prevented client B's commit");
    service.close_project(second.handle);
    require(service.get_saved_snapshot(second.snapshot.handle).project().digest == second.snapshot.digest,
        "Closing the last alias invalidated an immutable snapshot pin");
    const auto third = fixture.open(service);
    require(third.handle != second.handle && third.snapshot.digest == committed.after_digest,
        "Opening a pinned coordinator after its last alias closed lost the coordinator or lease");
    { auto context = service.read(view); require(record(context.project().symbols, "b").name == "_b", "Reopening changed a pinned view"); }
}

void independent_draft_preparation()
{
    Fixture fixture;
    std::atomic<bool> armed = false;
    std::atomic<unsigned> preparations = 0;
    std::latch entered(1), release(1);
    MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
        if (point == ServicePoint::DraftPreparing && armed && preparations.fetch_add(1) == 0) {
            entered.count_down(); release.wait();
        }
    });
    const auto opened = fixture.open(service);
    auto first = service.begin_draft(opened.snapshot.handle), second = service.begin_draft(opened.snapshot.handle);
    armed = true;
    std::exception_ptr first_error, second_error;
    std::mutex completed_mutex;
    std::condition_variable completed;
    bool second_completed = false;
    std::thread left([&] {
        try { first = apply(service, first, rename("a", "_prepared_a")); }
        catch (...) { first_error = std::current_exception(); }
    });
    entered.wait();
    {
        auto context = service.read(second.handle, second.generation);
        require(record(context.project().symbols, "b").name == "_b", "A blocked preparation prevented a separate draft read");
    }
    std::thread right([&] {
        try { second = apply(service, second, rename("b", "_prepared_b")); }
        catch (...) { second_error = std::current_exception(); }
        { std::lock_guard lock(completed_mutex); second_completed = true; }
        completed.notify_one();
    });
    bool independent = false;
    {
        std::unique_lock lock(completed_mutex);
        independent = completed.wait_for(lock, std::chrono::seconds(10), [&] { return second_completed; });
    }
    release.count_down(); left.join(); right.join();
    if (first_error) std::rethrow_exception(first_error);
    if (second_error) std::rethrow_exception(second_error);
    require(independent && first.dirty && second.dirty, "Draft preparation held a project-global mutex");
}

void record_and_dependency_conflicts()
{
    const auto run = [](const std::vector<Operation>& intended, const std::vector<Operation>& outside,
                        std::string_view expected_name) {
        Fixture fixture;
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        auto draft = apply(service, service.begin_draft(opened.snapshot.handle), intended);
        external_commit(fixture, outside);
        const auto external = load_project(fixture.project_path).digest;
        bool conflicted = false;
        try { (void)service.commit(opened.handle, request(draft, "collision")); }
        catch (const ServiceError& error) {
            conflicted = true;
            require(error.code() == ServiceErrorCode::Conflict && error.conflict(), "Conflict did not carry typed state");
            require(error.conflict()->latest.digest == external && error.conflict()->draft.generation == draft.generation
                && !error.conflict()->record_ids.empty(), "Conflict state did not identify the latest snapshot and preserved draft");
            require(service.get_saved_snapshot(error.conflict()->latest.handle).project().digest == external,
                "Conflict snapshot was not an immutable pin of the other writer");
        }
        require(conflicted, "A colliding service commit was accepted");
        require(load_project(fixture.project_path).digest == external, "A refused service commit changed the other writer");
        const auto retained = service.draft_info(draft.handle);
        require(retained.generation == draft.generation && retained.dirty, "Conflict did not preserve its draft");
        const auto context = service.read(draft.handle, draft.generation);
        require(record(context.project().symbols, "a").name == expected_name, "Conflict discarded the intended symbol edit");
    };
    run(rename("a", "_ours"), rename("a", "_theirs"), "_ours");
    ContributionPatch owner; owner.alignment = std::uint32_t{8};
    run(rename("a", "_ours"), {ContributionOperation{"left", EditMode::Update, owner}}, "_ours");
    TypePatch type; type.alignment = std::uint32_t{8};
    run(rename("a", "_ours"), {TypeOperation{"type", EditMode::Update, type}}, "_ours");
    ContributionPatch anchor; anchor.size = 0x30;
    run({RebindOperation{"ref-a", "right"}}, {ContributionOperation{"right", EditMode::Update, anchor}}, "_a");
    run({RebindOperation{"ref-a", "a"}}, {ResizeOperation{"left", {}, 0x3030}}, "_a");
}

// The module whose object defines an absolute symbol is read by a draft that sets it or that edits the symbol.
void absolute_symbol_module_conflicts()
{
    const auto run = [](bool defined, const std::vector<Operation>& intended) {
        Fixture fixture([&](Project& project) {
            project.schema_version = 3;
            project.required_features["absolute-references"] = 1;
            project.modules.push_back({"exsup", "exsup", "exsup.obj", "modules/exsup.toml"});
            project.symbols.push_back({"fixed", "__except_list", "", "", {}, SymbolBinding::External, SymbolKind::Data});
            project.symbols.back().absolute_value = 0;
            if (defined) project.symbols.back().absolute_module_id = "exsup";
        });
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), intended);
        ModulePatch moved; moved.object_path = "crt/exsup.obj";
        external_commit(fixture, {ModuleOperation{"exsup", EditMode::Update, moved}});
        refuses([&] { (void)service.commit(opened.handle, request(draft, "absolute-module")); }, ServiceErrorCode::Conflict);
    };
    SymbolPatch owner; owner.absolute_module_id = "exsup";
    run(false, {SymbolOperation{"fixed", EditMode::Update, owner}});
    run(true, rename("fixed", "__except_list_renamed"));
}

// OLDNAMES.LIB declares _old for _b, and _other for _a.
void add_library_aliases(Project& project, const StableId& first = "b", const StableId& second = "a")
{
    project.schema_version = 3;
    project.required_features["weak-externals"] = 1;
    project.modules.push_back({"oldnames", "oldnames/old", "oldnames/old.obj", "modules/oldnames.toml", ModuleOrigin::Library});
    project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
        {{"library", "OLDNAMES.LIB", std::string(64, 'a'), "64"}}});
    const auto row = [](const std::string& id, const std::string& name, const std::string& target) {
        return std::vector<std::string>{id, "weak-external-v1", target, "library", "1", Json{{"version", 1}, {"unit_kind", "module"},
            {"unit", "oldnames"}, {"name", name}, {"fallback_kind", "symbol"}, {"search", 3}}.dump()};
    };
    project.extra_tables.push_back({"evidence/library.csv", metadata_schema(MetadataKind::Evidence).header,
        {row("alias-old", "_old", first), row("alias-other", "_other", second)}});
}
std::vector<Operation> use_alias(const StableId& reference, std::optional<StableId> target, std::optional<StableId> alias)
{
    RelocationPatch patch; patch.target_id = std::move(target); patch.alias_id = std::move(alias);
    return {RelocationOperation{reference, EditMode::Update, patch}};
}

void relocation_alias_conflicts()
{
    // A draft that uses an alias conflicts with a saved change that makes the alias invalid or gives it another name.
    const auto run = [](const std::function<void(Project&)>& outside, bool conflict) {
        Fixture fixture([](Project& project) { add_library_aliases(project); });
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), use_alias("ref-a", {}, "alias-old"));
        ProjectEditor editor(load_project_snapshot(fixture.project_path));
        require(editor.apply("External edit", outside), "The external edit changed nothing");
        const auto changes = editor.prepare_save("External save");
        editor.mark_saved(commit_project_changes(editor.base(), changes).snapshot);
        const auto commit = [&] { return service.commit(opened.handle, request(draft, "alias")); };
        if (conflict) return refuses([&] { (void)commit(); }, ServiceErrorCode::Conflict);
        require(commit().status == OperationStatus::Committed, "An independent change stopped the alias");
        require(record(load_project(fixture.project_path).references, "ref-a").alias_id == "alias-old", "The merged save lost the alias");
    };
    const auto records = [](Project& p) -> auto& {
        return std::ranges::find_if(p.extra_tables, [](const auto& table) { return table.path.starts_with("evidence/"); })->rows;
    };
    run([&](Project& p) { auto detail = Json::parse(records(p)[0][5]); detail["name"] = "_renamed"; records(p)[0][5] = detail.dump(); }, true);
    run([&](Project& p) { records(p).erase(records(p).begin()); }, true);
    run([&](Project& p) { records(p)[0][2] = "a"; }, true);
    run([](Project& p) { p.contributions.push_back({"own", "oldnames", "section", Rva{0x3080}, 4, SectionKind::Data, 4}); }, true);
    run([](Project& p) { p.types.push_back({"unrelated", "Unrelated", 4, 4, "types/shared.toml"}); }, false);
}

void relocation_aliases_in_drafts()
{
    Fixture fixture([](Project& project) { add_library_aliases(project); });
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    const auto alias = [&](const DraftInfo& draft) {
        return record(service.read(draft.handle, draft.generation).project().references, "ref-a").alias_id;
    };
    auto draft = service.begin_draft(opened.snapshot.handle);
    bool refused = false;
    try { (void)apply(service, draft, use_alias("ref-a", {}, "alias-other")); }
    catch (const ValidationError& error) { refused = std::string_view(error.what()).find("has the default _a") != std::string_view::npos; }
    require(refused, "An alias of another target was accepted");
    draft = apply(service, draft, use_alias("ref-a", {}, "alias-old"));
    require(alias(draft) == "alias-old", "The draft has no alias");
    // The alias survives a rebase over another save.
    external_commit(fixture, rename("a", "_outside"));
    draft = service.rebase(draft.handle, draft.generation).draft;
    require(alias(draft) == "alias-old", "Rebase lost the alias");
    const auto set = service.commit(opened.handle, request(draft, "set"));
    require(set.status == OperationStatus::Committed, "The alias was not saved");
    // Another target clears it, which the result and the preview both report.
    draft = service.begin_draft(service.refresh(opened.handle).handle);
    const auto moved = service.apply(draft.handle, draft.generation, use_alias("ref-a", "a", {}), "Another target");
    const std::vector<ClearedReferenceAlias> lost{{"ref-a", "alias-old"}};
    draft = moved.draft;
    require(moved.cleared_aliases == lost && alias(draft).empty(), "The result does not list the cleared alias");
    require(service.preview(draft.handle, draft.generation, "Preview").cleared_aliases == lost, "The preview does not list the cleared alias");
    draft = service.undo(draft.handle, draft.generation);
    require(alias(draft) == "alias-old" && service.preview(draft.handle, draft.generation, "Preview").cleared_aliases.empty(),
        "Undo did not restore the alias");
    draft = service.redo(draft.handle, draft.generation);
    require(alias(draft).empty(), "Redo did not clear the alias");
    draft = apply(service, draft, use_alias("ref-a", {}, "alias-other"));
    require(service.preview(draft.handle, draft.generation, "Preview").cleared_aliases.empty(), "Another alias is listed as a cleared one");
}

// A compact operation stores only a digest of its changed IDs; its receipt, undo, redo and a restart have to give the same list.
void compact_alias_operation_ids()
{
    TemporaryDirectory directory;
    const auto bytes = testing::names_list_image();
    const auto image_path = directory.path / "names.exe", project_path = directory.path / "project", imports = directory.path / "imports";
    fs::create_directory(imports);
    write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    auto project = create_project(parse_pe(bytes), "Compact alias", "names.exe");
    project.id = "project";
    const auto data = std::ranges::find(project.sections, Rva{testing::names_data}, &LogicalSection::start);
    require(data != project.sections.end(), "The fixture image has no data section");
    project.modules = {{"module", "main", "main.obj", "modules/main.toml"}};
    project.contributions = {{"data", "module", data->id, Rva{testing::names_data}, 0x40, SectionKind::Data, 4}};
    project.symbols = {{"item", "_item", "", "data", Rva{testing::names_data + 8}, SymbolBinding::External, SymbolKind::Data, 4}};
    project.references = {{"used", "data", Rva{testing::names_data + 16}, RelocationKind::Dir32, "item"},
                          {"neighbor", "data", Rva{testing::names_data + 20}, RelocationKind::Dir32, "item"}};
    add_library_aliases(project, "item", "item");
    save_project_new(project, project_path);
    const ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}, {}, {imports}};
    using Ids = std::vector<StableId>;
    const auto listed = [](const MappingService& service, const ProjectInfo& opened, std::string_view operation) {
        return service.operation_ids(opened.handle, operation, {0, 256}).entries;
    };
    std::map<std::string, Ids> operations;
    {
        MappingService service(roots);
        const auto opened = service.open_project(project_path, image_path);
        const auto finish = [&](const DraftInfo& draft, const std::string& operation) {
            const auto committed = service.commit(opened.handle, request(draft, operation));
            require(committed.status == OperationStatus::Committed, operation + " did not commit: " + committed.message);
            std::ifstream input(project_path / ".local" / "diffzilla" / "service" / "operations" / (sha256(operation) + ".json"), std::ios::binary);
            require(Json::parse(input).contains("changed_digest") == (operation == "set" || operation == "clear"),
                operation + " has another kind of journal entry than expected");
            operations[operation] = listed(service, opened, operation);
            return committed.receipt_id;
        };
        unsigned added = 0;
        const auto save = [&](const std::string& operation, const StableId& alias) {
            const auto list = imports / (operation + ".csv");
            write(list, testing::names_hex(testing::names_base + testing::names_bss + 4 * added) + ",_v" + std::to_string(added) + ",4\n");
            ++added;
            auto draft = service.begin_draft(service.refresh(opened.handle).handle);
            const auto preview = service.preview_names_list(draft.handle, draft.generation, list);
            draft = service.apply_names_list(draft.handle, draft.generation, list, preview.digest, "Add a name").draft;
            draft = apply(service, draft, use_alias("used", {}, alias));
            draft = service.undo(draft.handle, draft.generation);
            return finish(service.redo(draft.handle, draft.generation), operation);
        };
        (void)save("set", "alias-old");
        const auto cleared = save("clear", "");
        const auto undone = finish(service.begin_reversal(opened.handle, cleared, "Undo a save"), "undo");
        require(record(load_project(project_path).references, "used").alias_id == "alias-old", "The undo did not bring the alias back");
        (void)finish(service.begin_reversal(opened.handle, undone, "Redo a save"), "redo");
        require(record(load_project(project_path).references, "used").alias_id.empty(), "The redo did not clear the alias again");
    }
    for (const auto& [operation, ids] : operations)
        require(std::ranges::count(ids, "used") && std::ranges::count(ids, "project") && !std::ranges::count(ids, "neighbor"),
            operation + " does not list exactly the changed relocation and the project");
    require(operations.at("undo") == operations.at("clear") && operations.at("redo") == operations.at("clear"), "The undo or redo lists other IDs");
    MappingService restarted(roots);
    const auto reopened = restarted.open_project(project_path, image_path);
    for (const auto& [operation, ids] : operations)
        require(listed(restarted, reopened, operation) == ids, operation + " lists other IDs after a restart");
}

std::vector<Operation> set_common(const StableId& id, bool value)
{
    ContributionPatch patch; patch.common = value;
    return {ContributionOperation{id, EditMode::Update, patch}};
}

// A draft that edits a symbol conflicts with a saved change of its allocation's COMMON state, and the other way round.
void common_allocation_conflicts()
{
    for (const bool outside : {false, true}) {
        Fixture fixture;
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        const auto common = set_common("left", true), other = outside ? rename("a", "_renamed") : set_common("left", true);
        ContributionPatch aligned; aligned.alignment = std::uint32_t{8};
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), other);
        external_commit(fixture, outside ? common : std::vector<Operation>{ContributionOperation{"left", EditMode::Update, aligned}});
        refuses([&] { (void)service.commit(opened.handle, request(draft, "common")); }, ServiceErrorCode::Conflict);
    }
}

void common_allocations_in_drafts()
{
    // Filler between two COMMON allocations that the mapping gives to another module.
    Fixture fixture([](Project& project) {
        project.modules.push_back({"crt", "crt", "crt.obj", "modules/crt.toml"});
        project.contributions.push_back({"globals", "module", "section", Rva{0x3100}, 0x14, SectionKind::Bss, 16});
        project.contributions.push_back({"filler", "crt", "section", Rva{0x3114}, 0xc, SectionKind::Bss, 4});
        project.symbols.push_back({"global", "_global", "", "globals", Rva{0x3100}, SymbolBinding::External, SymbolKind::Data, 0x14});
    });
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    const auto allocation = [&](const DraftInfo& draft) {
        return record(service.read(draft.handle, draft.generation).project().contributions, "globals");
    };
    const auto filler = [&](const DraftInfo& draft) {
        return std::ranges::count(service.check(draft.handle, draft.generation), "common-filler", &Diagnostic::code);
    };
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), set_common("globals", true));
    require(allocation(draft).common && filler(draft) == 1, "The draft has no COMMON allocation or no warning for its filler");
    draft = service.undo(draft.handle, draft.generation);
    require(!allocation(draft).common && filler(draft) == 0, "Undo did not clear the COMMON state");
    draft = service.redo(draft.handle, draft.generation);
    require(allocation(draft).common && filler(draft) == 1, "Redo did not set the COMMON state");
    // What the warning says to do: both changes in one edit.
    ContributionPatch longer; longer.size = 0x20;
    draft = apply(service, draft, {ContributionOperation{"filler", EditMode::Remove}, ContributionOperation{"globals", EditMode::Update, longer}});
    require(allocation(draft).common && allocation(draft).size == 0x20 && filler(draft) == 0, "Removing the filler did not work");
    require(service.commit(opened.handle, request(draft, "common")).status == OperationStatus::Committed, "The COMMON allocation was not saved");
    const auto saved = load_project(fixture.project_path);
    require(record(saved.contributions, "globals").common && record(saved.contributions, "globals").size == 0x20,
        "The save lost the COMMON state");
}

void a_full_operation_journal_forgets_what_has_expired()
{
    Fixture fixture;
    // The second save must land inside the first one's lifetime; one second was too short under a loaded full run.
    ServiceLimits limits; limits.journal_entries = 1; limits.idempotency_ttl = std::chrono::seconds(3);
    {
        MappingService service(fixture.roots(), limits);
        const auto opened = fixture.open(service);
        const auto save = [&](std::string id) {
            TypePatch addition; addition.name = id;
            const auto snapshot = service.refresh(opened.handle);
            const auto draft = apply(service, service.begin_draft(snapshot.handle), {TypeOperation{id, EditMode::Add, addition}});
            return service.commit(opened.handle, request(draft, id));
        };
        require(save("first").status == OperationStatus::Committed, "First operation wasn't saved");
        refuses([&] { (void)save("too-soon"); }, ServiceErrorCode::LimitExceeded);
        std::this_thread::sleep_for(std::chrono::milliseconds(3100));
        require(save("second").status == OperationStatus::Committed, "An expired operation still held the journal's only place");
        require(record(load_project(fixture.project_path).types, "second").name == "second", "Second operation wasn't saved");
    }
    // A reopened service reads the journal that's left.
    MappingService reopened(fixture.roots(), limits);
    (void)fixture.open(reopened);
}

fs::path journal_file(const Fixture& fixture, std::string_view operation_id)
{
    return fixture.project_path / ".local" / "diffzilla" / "service" / "operations" / (sha256(operation_id) + ".json");
}
std::string journal_name(std::string_view operation_id)
{
    return ".local/diffzilla/service/operations/" + sha256(operation_id) + ".json";
}
Json read_journal(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return Json::parse(input);
}
CommitResult save_type(MappingService& service, const ProjectInfo& opened, const std::string& id)
{
    TypePatch addition; addition.name = id;
    const auto snapshot = service.refresh(opened.handle);
    const auto draft = apply(service, service.begin_draft(snapshot.handle), {TypeOperation{id, EditMode::Add, addition}});
    const auto saved = service.commit(opened.handle, request(draft, id));
    require(saved.status == OperationStatus::Committed, "Journal fixture operation was not saved");
    return saved;
}
// The refusal's message, for a refusal with the expected code.
template<class F> std::string refusal(F&& function, ServiceErrorCode code)
{
    try { function(); }
    catch (const ServiceError& error) { require(error.code() == code, error.what()); return error.what(); }
    throw std::runtime_error("Expected service refusal did not occur");
}

// Opening a project forgets expired finished entries before it checks receipts, and checks the live committed
// entries against their receipts' manifests.
void journal_load_forgets_expired_entries_and_checks_live_ones()
{
    Fixture fixture;
    std::string old_receipt, live_receipt;
    {
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        old_receipt = save_type(service, opened, "old").receipt_id;
        live_receipt = save_type(service, opened, "live").receipt_id;
    }
    const auto history = fixture.project_path / ".local" / "diffzilla" / "history";
    // An expired committed entry is not checked: its receipt is gone, and the project still opens.
    auto old = read_journal(journal_file(fixture, "old"));
    old["expires"] = 1;
    write(journal_file(fixture, "old"), old.dump() + '\n');
    fs::remove_all(history / old_receipt);
    {
        MappingService restarted(fixture.roots());
        const auto opened = fixture.open(restarted);
        require(!opened.mutation_frozen && opened.journal_problems.empty(), "An expired entry was checked or froze the project");
        require(!fs::exists(journal_file(fixture, "old")), "An expired entry's file was not deleted");
        refuses([&] { (void)restarted.operation_status(opened.handle, "old"); }, ServiceErrorCode::InvalidRequest);
        require(restarted.operation_status(opened.handle, "live").status == OperationStatus::Committed,
            "The live entry was not loaded");
    }
    // A live committed entry is still checked: a fence that differs from its manifest, a manifest that is gone and a
    // receipt that is gone each stop it loading.
    const auto live = read_journal(journal_file(fixture, "live"));
    const auto check = [&](std::string_view expected) {
        MappingService restarted(fixture.roots());
        const auto opened = fixture.open(restarted);
        require(opened.mutation_frozen && opened.journal_problems.size() == 1
            && opened.journal_problems[0].file == journal_name("live") && opened.journal_problems[0].operation_id == "live"
            && opened.journal_problems[0].reason.find(expected) != std::string::npos,
            "A live entry was not checked against its receipt: " + std::string(expected));
    };
    auto changed = live;
    changed["after_digest"] = sha256("another state");
    write(journal_file(fixture, "live"), changed.dump() + '\n');
    check("verified receipt differs from the operation publication fence");
    write(journal_file(fixture, "live"), live.dump() + '\n');
    const auto manifest = history / live_receipt / "manifest.bin";
    const auto moved = fixture.directory.path / "manifest.bin";
    fs::rename(manifest, moved);
    check("has no manifest.bin");
    fs::rename(moved, manifest);
    fs::rename(history / live_receipt, fixture.directory.path / "receipt");
    check("a committed operation has no verified receipt");
    fs::rename(fixture.directory.path / "receipt", history / live_receipt);
    MappingService restarted(fixture.roots());
    require(!fixture.open(restarted).mutation_frozen, "A restored receipt did not load");
}

// One journal file that does not load is reported with its reason, and the other entries still load.
void journal_problem_is_reported_and_the_rest_loads()
{
    Fixture fixture;
    {
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        (void)save_type(service, opened, "first");
        (void)save_type(service, opened, "second");
    }
    const auto broken = journal_file(fixture, "broken");
    write(broken, "{\"operation_id\": \"broken\", \"version\": 2}\n");
    MappingService restarted(fixture.roots());
    const auto opened = fixture.open(restarted);
    require(opened.mutation_frozen && opened.journal_problems.size() == 1, "The unreadable entry was not reported");
    const auto& problem = opened.journal_problems[0];
    require(problem.file == journal_name("broken") && problem.operation_id == "broken"
        && problem.reason == "operation journal identity or schema is invalid", "The problem lost its file or reason: " + problem.reason);
    for (const auto* id : {"first", "second"})
        require(restarted.operation_status(opened.handle, id).status == OperationStatus::Committed, "An entry after the problem did not load");
    const auto frozen = refusal([&] { (void)restarted.begin_draft(opened.snapshot.handle); }, ServiceErrorCode::MutationFrozen);
    require(frozen.find(journal_name("broken")) != std::string::npos && frozen.find("operation journal identity or schema is invalid") != std::string::npos
        && frozen.find("does not load") != std::string::npos, "The frozen refusal does not say which file and why: " + frozen);
    const auto unknown = refusal([&] { (void)restarted.operation_status(opened.handle, "broken"); }, ServiceErrorCode::MutationFrozen);
    require(unknown.find("no record") != std::string::npos && unknown.find(journal_name("broken")) != std::string::npos,
        "A missing record does not point to the file that did not load: " + unknown);
    // A file that is not JSON has no operation ID to report.
    write(broken, "not json");
    require(restarted.reconcile(opened.handle, "first").status == OperationStatus::Committed, "Reconcile failed");
    const auto again = fixture.open(restarted);
    require(again.mutation_frozen && again.journal_problems.size() == 1 && again.journal_problems[0].operation_id.empty()
        && !again.journal_problems[0].reason.empty(), "A file that is not JSON was not reported");
    // Once the file is gone, the next reconcile reads the journal again and the project accepts changes.
    fs::remove(broken);
    require(restarted.reconcile(opened.handle, "second").status == OperationStatus::Committed, "Reconcile failed");
    require(!restarted.draft_info(restarted.begin_draft(opened.snapshot.handle).handle).dirty, "The project stayed frozen");
}

// A journal file that still does not load moves to the unreadable folder on request. It is never deleted, the project
// accepts changes again, and a later scan skips the folder.
void unreadable_journal_file_moves_out_of_the_journal()
{
    Fixture fixture;
    {
        MappingService service(fixture.roots());
        (void)save_type(service, fixture.open(service), "first");
    }
    const auto broken = journal_file(fixture, "broken");
    const std::string bytes = "{\"operation_id\": \"broken\", \"version\": 2}\n";
    write(broken, bytes);
    const auto name = sha256(std::string_view("broken")) + ".json";
    const auto folder = fixture.project_path / ".local" / "diffzilla" / "service" / "operations" / "unreadable";
    {
    MappingService restarted(fixture.roots());
    const auto opened = fixture.open(restarted);
    require(opened.mutation_frozen && opened.journal_problems.size() == 1, "The unreadable entry was not reported");
    const auto frozen = refusal([&] { (void)restarted.begin_draft(opened.snapshot.handle); }, ServiceErrorCode::MutationFrozen);
    require(frozen.find("operation.abandon_unknown with journal_file moves it to .local/diffzilla/service/operations/unreadable/")
        != std::string::npos, "The frozen refusal does not say how to move the file: " + frozen);
    // Only a listed file: not one that loaded, another folder, a separator or "..".
    for (const std::string value : {std::string("first"), sha256(std::string_view("first")) + ".json", std::string("missing"),
                                    "../" + sha256(std::string_view("broken")) + ".json", "unreadable/" + sha256(std::string_view("broken")) + ".json",
                                    ".local/diffzilla/service/operations/../operations/" + sha256(std::string_view("broken")) + ".json",
                                    std::string("..")})
        (void)refusal([&] { (void)restarted.quarantine_journal_file(opened.handle, value); }, ServiceErrorCode::InvalidRequest);
    require(fs::exists(broken), "A refused request moved the file");
    // Not while an interrupted save is pending.
    const auto pending = fixture.project_path / ".local" / "diffzilla" / "pending";
    fs::create_directories(pending);
    const auto waiting = refusal([&] { (void)restarted.quarantine_journal_file(opened.handle, "broken"); }, ServiceErrorCode::InvalidRequest);
    require(waiting.find(".local/diffzilla/pending") != std::string::npos && fs::exists(broken),
        "A pending save did not stop the move: " + waiting);
    fs::remove(pending);
    // By the operation ID: the file moves, unchanged, and the project accepts changes.
    const auto moved = restarted.quarantine_journal_file(opened.handle, "broken");
    require(moved.file == journal_name("broken") && moved.moved_to == ".local/diffzilla/service/operations/unreadable/" + name
        && !moved.mutation_frozen && moved.journal_problems.empty(), "The move was not reported: " + moved.moved_to);
    require(moved.warnings.size() == 1 && moved.warnings[0] == "An operation journal file that did not load was moved to "
        + moved.moved_to + " (operation broken). Check the saved mapping before continuing.", "The warning was wrong");
    require(!fs::exists(broken) && fs::exists(folder / name), "The file was not moved");
    {
        std::ifstream input(folder / name, std::ios::binary);
        require(std::string(std::istreambuf_iterator<char>(input), {}) == bytes, "The moved file changed");
    }
    (void)save_type(restarted, opened, "after");
    }
    // The same name again, by the file as journal_problems gives it: it gets a number, and both files stay.
    write(broken, "not json");
    {
    MappingService second_service(fixture.roots());
    const auto again = fixture.open(second_service);
    require(again.mutation_frozen && again.journal_problems.size() == 1, "The second unreadable file was not reported");
    const auto second = second_service.quarantine_journal_file(again.handle, again.journal_problems[0].file);
    require(second.moved_to == ".local/diffzilla/service/operations/unreadable/" + sha256(std::string_view("broken")) + "-2.json"
        && !second.mutation_frozen && second.warnings.size() == 1
        && second.warnings[0].find("(operation") == std::string::npos, "The second move was wrong: " + second.moved_to);
    require(fs::exists(folder / name) && fs::exists(folder / (sha256(std::string_view("broken")) + "-2.json")), "A moved file was lost");
    }
    // A later scan skips the unreadable folder.
    MappingService reopened(fixture.roots());
    const auto clean = fixture.open(reopened);
    require(!clean.mutation_frozen && clean.journal_problems.empty(), "The unreadable folder was read as a journal file");
    require(reopened.operation_status(clean.handle, "after").status == OperationStatus::Committed, "The journal did not load");
}

// A busy project lock while the journal is checked lists the entries, and the next open or reconcile loads them.
void journal_busy_lock_does_not_freeze_until_restart()
{
    Fixture fixture;
    {
        MappingService service(fixture.roots());
        (void)save_type(service, fixture.open(service), "held");
    }
    for (const bool by_reconcile : {false, true}) {
        std::optional<detail::ProjectTransaction> lock;
        bool armed = true;
        MappingService restarted(fixture.roots(), {}, [&](ServicePoint point) {
            if (point != ServicePoint::JournalVerifying || !std::exchange(armed, false)) return;
            lock.emplace(fixture.project_path, [] { return detail::ProjectFiles{}; }, [](const detail::ProjectFiles&) {},
                         detail::TransactionCheckpoint{}, nullptr, nullptr, detail::TransactionOpen::ReadOnly);
        });
        const auto opened = fixture.open(restarted);
        require(lock && opened.mutation_frozen && opened.journal_problems.size() == 1
            && opened.journal_problems[0].operation_id == "held"
            && opened.journal_problems[0].reason.find("busy") != std::string::npos, "A busy lock was not reported");
        refuses([&] { (void)restarted.begin_draft(opened.snapshot.handle); }, ServiceErrorCode::MutationFrozen);
        lock.reset();
        if (by_reconcile)
            require(restarted.reconcile(opened.handle, "held").status == OperationStatus::Committed, "Reconcile did not load the entry");
        else
            require(!fixture.open(restarted).mutation_frozen, "Opening again did not load the entry");
        require(restarted.operation_status(opened.handle, "held").status == OperationStatus::Committed
            && !restarted.draft_info(restarted.begin_draft(opened.snapshot.handle).handle).dirty, "The busy lock froze the project");
    }
}

void explicit_rebase_and_identity_collision()
{
    Fixture fixture;
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    TypePatch addition; addition.name = "Added type";
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), {TypeOperation{"added", EditMode::Add, addition}});
    external_commit(fixture, rename("b", "_outside"));
    refuses([&] { (void)service.commit(opened.handle, request(draft, "before-rebase")); }, ServiceErrorCode::Conflict);
    const auto rebased = service.rebase(draft.handle, draft.generation);
    require(rebased.draft.generation > draft.generation
        && std::ranges::find(rebased.changed_ids, "b") != rebased.changed_ids.end(), "Rebase did not report changed semantic identities");
    const auto saved = service.commit(opened.handle, request(rebased.draft, "after-rebase"));
    require(saved.status == OperationStatus::Committed && record(load_project(fixture.project_path).types, "added").name == "Added type",
        "Explicit structural rebase did not retain its addition");
    const auto refreshed = service.refresh(opened.handle);
    SymbolPatch derived; derived.name = "_derived"; derived.binding = SymbolBinding::External;
    derived.kind = SymbolKind::Data; derived.rva = Rva{0x3080};
    auto collision = apply(service, service.begin_draft(refreshed.handle), {SymbolOperation{"", EditMode::Add, derived}});
    external_commit(fixture, {SymbolOperation{"", EditMode::Add, derived}});
    refuses([&] { (void)service.rebase(collision.handle, collision.generation); }, ServiceErrorCode::Conflict);
    require(service.draft_info(collision.handle).generation == collision.generation,
        "A failed identity replay changed the draft generation");
}

void views_generations_and_limits()
{
    Fixture fixture;
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    const auto first = service.open_view(opened.snapshot.handle), second = service.open_view(opened.snapshot.handle);
    {
        auto left = service.read(first), right = service.read(second);
        require(&left.project() == &right.project(), "Two views did not share their immutable snapshot");
        require(&left.listing() != &right.listing() && &left.queries() != &right.queries(), "Views shared mutable caches");
        left.listing().set_decode_seeds({Rva{0x1000}});
        require(right.listing().decode_seeds().empty(), "A view leaked its decode seeds into another view");
    }
    auto draft = service.begin_draft(opened.snapshot.handle);
    const auto original_generation = draft.generation;
    draft = apply(service, draft, rename("a", "_renamed"));
    refuses([&] { (void)service.read(draft.handle, original_generation); }, ServiceErrorCode::StaleGeneration);
    refuses([&] { (void)service.apply(draft.handle, original_generation, rename("b", "_stale"), "Stale edit"); }, ServiceErrorCode::StaleGeneration);
    auto undone = service.undo(draft.handle, draft.generation);
    require(!undone.dirty && undone.redo.size() == 1, "Draft undo did not restore its base");
    draft = service.redo(draft.handle, undone.generation);
    require(draft.dirty && service.preview(draft.handle, draft.generation, "Preview").changes.files().size() == 1,
        "Draft redo or preview lost its operation group");
    require(service.check(draft.handle, draft.generation).empty(), "Valid service fixture reported diagnostics");
    service.discard(draft.handle, draft.generation);
    refuses([&] { (void)service.draft_info(draft.handle); }, ServiceErrorCode::InvalidHandle);
    service.close_view(first); service.close_view(second);
    service.close_project(opened.handle);
    refuses([&] { (void)service.pin(opened.handle); }, ServiceErrorCode::InvalidHandle);
    service.close_snapshot(opened.snapshot.handle);
    MappingService another(fixture.roots());
    const auto reopened = fixture.open(another);
    refuses([&] { (void)another.get_saved_snapshot(opened.snapshot.handle); }, ServiceErrorCode::InvalidHandle);
    another.close_project(reopened.handle);
    another.close_snapshot(reopened.snapshot.handle);

    ServiceLimits limits; limits.views = 1; limits.drafts = 1; limits.snapshots = 1; limits.operations_per_group = 1;
    MappingService limited(fixture.roots(), limits);
    const auto bounded = fixture.open(limited);
    const auto view = limited.open_view(bounded.snapshot.handle);
    refuses([&] { (void)limited.open_view(bounded.snapshot.handle); }, ServiceErrorCode::LimitExceeded);
    refuses([&] { (void)limited.pin(bounded.handle); }, ServiceErrorCode::LimitExceeded);
    const auto one = limited.begin_draft(bounded.snapshot.handle);
    refuses([&] { (void)limited.begin_draft(bounded.snapshot.handle); }, ServiceErrorCode::LimitExceeded);
    const std::vector<Operation> two{rename("a", "_a1")[0], rename("b", "_b1")[0]};
    refuses([&] { (void)limited.apply(one.handle, one.generation, two, "Over limit"); }, ServiceErrorCode::LimitExceeded);
    limited.close_view(view);
}

void roots_images_and_creation()
{
    Fixture fixture;
    TemporaryDirectory outside;
    MappingService service(fixture.roots());
    refuses([&] { (void)service.open_project(outside.path); }, ServiceErrorCode::InvalidPath);
    refuses([&] { (void)service.output_path(outside.path / "export"); }, ServiceErrorCode::InvalidPath);
    refuses([&] { (void)service.output_path(fixture.directory.path / ".." / "escaped"); }, ServiceErrorCode::InvalidPath);
    require(service.output_path(fixture.directory.path / "new-output") == fixture.directory.path / "new-output",
        "An allowed new output path was rejected");
    std::error_code link_error;
    fs::create_directory_symlink(outside.path, fixture.directory.path / "link", link_error);
    if (!link_error) refuses([&] { (void)service.output_path(fixture.directory.path / "link" / "output"); }, ServiceErrorCode::InvalidPath);
    const auto opened = fixture.open(service);
    auto bytes = testing::SyntheticPe{}.build(); bytes[0x800] = std::byte{0x42};
    const auto mismatch = fixture.directory.path / "mismatch.exe";
    write(mismatch, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    bool rejected = false;
    try { (void)service.attach_image(opened.handle, mismatch); }
    catch (const QueryError& error) { rejected = true; require(error.code() == QueryErrorCode::ImageMismatch, error.what()); }
    require(rejected, "A mismatching image was attached");
    require(service.get_image(opened.snapshot.handle)->sha256() == load_pe(fixture.image_path).sha256(),
        "Rejected attachment changed the pinned image");
    ServiceCreateOptions options; options.name = "Created fixture"; options.seed_imports = true;
    const auto created = service.create_project(fixture.directory.path / "created", fixture.image_path, options);
    require(created.snapshot.image_attached && !service.get_saved_snapshot(created.snapshot.handle).project().symbols.empty(),
        "Project creation or import seeding failed");
    refuses([&] { (void)service.create_project(fixture.directory.path / "created", fixture.image_path, options); }, ServiceErrorCode::Conflict);
}

void seed_and_definition_intentions()
{
    Fixture fixture;
    MappingService service(fixture.roots());
    const auto named = service.create_project(fixture.directory.path / "unseeded", fixture.image_path);
    require(service.get_saved_snapshot(named.snapshot.handle).project().name == "image", "Empty create name did not use the image stem");
    const auto base = service.get_saved_snapshot(named.snapshot.handle);
    const auto begun = service.begin_draft(named.snapshot.handle);
    auto seeded = service.apply_seed_imports(begun.handle, begun.generation, "Seed fixture imports");
    require(seeded.seed.symbols == 3 && seeded.draft.undo == std::vector<std::string>{"Seed fixture imports"},
        "Import seeding did not record one owned intention");
    auto undone = service.undo(seeded.draft.handle, seeded.draft.generation);
    require(!undone.dirty, "Import seed undo lost its base");
    seeded.draft = service.redo(undone.handle, undone.generation);
    ProjectEditor outside(load_project_snapshot(named.root));
    outside.apply("External name", [](Project& project) { project.name = "External name"; });
    const auto outside_saved = commit_project_changes(outside.base(), outside.prepare_save("External name"));
    outside.mark_saved(outside_saved.snapshot);
    refuses([&] { (void)service.commit(named.handle, request(seeded.draft, "seed-stale")); }, ServiceErrorCode::Conflict);
    seeded.draft = service.rebase(seeded.draft.handle, seeded.draft.generation).draft;
    const auto saved = service.commit(named.handle, request(seeded.draft, "seed-rebased"));
    require(saved.status == OperationStatus::Committed && saved.snapshot, "Rebased seed intention was not committed");
    const auto snapshot = service.get_saved_snapshot(saved.snapshot->handle);
    const auto& project = snapshot.project();
    require(project.name == "External name", "Import seed replay lost an unrelated native edit");
    std::vector<StableId> created;
    for (const auto slot : {0x2060u, 0x2064u, 0x2070u}) {
        const auto key = rpc::hex_quantity(slot);
        const auto symbol = derived_id(project.image.sha256, "import", key);
        created.push_back(symbol); created.push_back(derived_id(project.image.sha256, "evidence-import", key));
        require(record(project.symbols, symbol).rva == Rva{slot}, "Seed replay changed an actual import identity");
    }
    const auto source = derived_id(project.image.sha256, "source", "imports");
    created.push_back(source); created.push_back(derived_id(project.image.sha256, "iat", ""));
    const auto parent = std::ranges::find_if(base.project().sections, [](const LogicalSection& section) { return section.name == ".rdata"; });
    require(parent != base.project().sections.end(), "Generated image has no import owner section");
    created.push_back(derived_id(project.image.sha256, "section-tail", parent->id));
    const auto receipt = service.receipt(named.handle, saved.receipt_id);
    for (const auto& id : created)
        require(std::ranges::find(receipt.entities(), id) != receipt.entities().end(), "Saved seed receipt omitted an actual derived identity");
    bool source_found = false;
    for (const auto& table : project.extra_tables) if (metadata_kind(table.path) == MetadataKind::Source)
        for (const auto& row : table.rows) if (row[0] == source) {
            source_found = true; require(row[3] == "3" && row[2] == project.image.sha256, "Import source record count or digest changed");
        }
    require(source_found, "Seed replay omitted its source metadata");

    const auto opened = fixture.open(service);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    DefineDescriptor definition;
    definition.kind = SymbolKind::Data; definition.binding = SymbolBinding::External;
    definition.start = Rva{0x3080}; definition.end = 0x3090;
    definition.module_id = "module"; definition.section_id = "section"; definition.name = " _defined ";
    definition.storage = SectionKind::Data; definition.size = 4;
    const auto defined = service.apply_definition(draft.handle, draft.generation, definition, "Define fixture data");
    require(defined.definition.changed && defined.draft.undo == std::vector<std::string>{"Define fixture data"},
        "Definition did not record its typed add operations as one group");
    {
        auto context = service.read(defined.draft.handle, defined.draft.generation);
        require(record(context.project().symbols, defined.definition.symbol_id).name == "_defined"
            && record(context.project().contributions, defined.definition.contribution_id).size == 0x10,
            "Definition differed from the native helper contract");
    }
    require(service.commit(opened.handle, request(defined.draft, "defined")).status == OperationStatus::Committed,
        "Logged definition could not replay with its original identities");
}

void edits_of_a_section_with_a_claim_use_the_original()
{
    std::string problems;
    const auto step = [&](std::string_view what, const std::function<void()>& run) {
        try { run(); } catch (const std::exception& error) { problems += std::string(what) + ": " + error.what() + '\n'; }
    };
    {
        Fixture fixture;
        testing::save_claims(fixture.project_path, load_pe(fixture.image_path),
            {testing::unrelated_claim(load_pe(fixture.image_path), "section", Rva{0x3180})});
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        DefineDescriptor definition;
        definition.kind = SymbolKind::Data; definition.storage = SectionKind::Data; definition.name = "_defined";
        definition.start = Rva{0x3080}; definition.end = 0x3090; definition.module_id = "module"; definition.section_id = "section";
        step("define", [&] {
            const auto draft = service.begin_draft(opened.snapshot.handle);
            (void)service.apply_definition(draft.handle, draft.generation, definition, "Define data");
        });
        step("reverse", [&] {
            RelocationPatch rejected; rejected.state = ReferenceState::Rejected;
            const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), {RelocationOperation{"ref-a", EditMode::Update, rejected}});
            const auto saved = service.commit(opened.handle, request(draft, "claimed-edit"));
            require(saved.status == OperationStatus::Committed, "The edit was not saved");
            const auto undo = service.begin_reversal(opened.handle, saved.receipt_id, "Undo the edit");
            require(service.commit(opened.handle, request(undo, "claimed-undo")).status == OperationStatus::Committed, "The reversal was not saved");
            require(record(load_project(fixture.project_path).references, "ref-a").state == ReferenceState::Accepted, "The reversal changed nothing");
        });
    }
    // The previews work on a private copy of the draft.
    TemporaryDirectory directory;
    const auto bytes = testing::lifecycle_switch_bytes();
    const auto image = parse_pe(bytes);
    const auto executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    const std::vector<Operation> claim{testing::unrelated_claim(image, "text", Rva{0x1180})};
    MappingService service({{directory.path}, {directory.path}, {directory.path}});
    save_project_new(testing::lifecycle_switch_project(image), directory.path / "open");
    save_project_new(testing::lifecycle_proved_switch_project(image), directory.path / "proved");
    step("storage preview", [&] {
        const auto opened = service.open_project(directory.path / "open", executable);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), claim);
        const auto preview = service.preview_switch_storage(draft.handle, draft.generation, "function", testing::lifecycle_switch_detail(image));
        require(preview.ready, preview.refusals.empty() ? "not ready" : preview.refusals.front());
    });
    step("reproof preview", [&] {
        const auto opened = service.open_project(directory.path / "proved", executable);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), claim);
        SymbolPatch renamed; renamed.name = "_renamed_switch";
        const std::vector<SwitchStorageReproofSelection> roots{{"function", "switch-proof", testing::lifecycle_switch_detail(image)}};
        const std::vector<Operation> prerequisites{SymbolOperation{"function", EditMode::Update, renamed}};
        const auto preview = service.preview_switch_storage_reproof(draft.handle, draft.generation, roots, prerequisites);
        require(preview.ready, preview.refusals.empty() ? "not ready" : preview.refusals.front());
    });
    require(problems.empty(), problems);
}

void duplicate_requests_and_restart()
{
    Fixture fixture;
    CommitRequest original;
    CommitResult committed;
    {
        MappingService service(fixture.roots());
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_saved"));
        original = request(draft, "unique-id");
        committed = service.commit(opened.handle, original);
        require(committed.status == OperationStatus::Committed && committed.snapshot.has_value(), "Commit result has no saved snapshot");
        const auto digest = load_project(fixture.project_path).digest;
        const auto retry = service.commit(opened.handle, original);
        require(retry.status == OperationStatus::Committed && retry.receipt_id == committed.receipt_id
            && load_project(fixture.project_path).digest == digest, "Matching retry performed another write");
        auto changed = original; changed.description = "Different payload";
        refuses([&] { (void)service.commit(opened.handle, changed); }, ServiceErrorCode::IdempotencyConflict);
        require(service.history(opened.handle).total == 1, "Duplicate requests published extra history");
    }
    const auto ledger_path = fixture.project_path / ".local" / "diffzilla" / "service" / "operations"
        / (sha256(original.operation_id) + ".json");
    std::ifstream input(ledger_path, std::ios::binary);
    auto ledger = Json::parse(input); input.close();
    ledger["expires"] = 1; ledger["status"] = "prepared";
    write(ledger_path, ledger.dump() + '\n');
    MappingService restarted(fixture.roots());
    const auto reopened = fixture.open(restarted);
    const auto status = restarted.operation_status(reopened.handle, original.operation_id);
    require(status.status == OperationStatus::Committed && status.expired, "Restart did not verify the prepared native receipt or retain expiry");
    const auto retry = restarted.commit(reopened.handle, original);
    require(retry.status == OperationStatus::Committed && retry.expired && retry.receipt_id == committed.receipt_id
        && restarted.history(reopened.handle).total == 1, "Expired request was treated as a fresh write");
}

// service.activity answers from another thread while a commit is stopped before publication, and lists the commit.
void activity_lists_a_running_commit()
{
    Fixture fixture;
    std::mutex mutex;
    std::condition_variable wake;
    bool reached = false, release = false;
    MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
        if (point != ServicePoint::BeforePublish) return;
        std::unique_lock lock(mutex);
        reached = true; wake.notify_all();
        wake.wait(lock, [&] { return release; });
    });
    require(service.activity().empty(), "An idle service lists activity");
    const auto opened = fixture.open(service);
    require(service.activity().empty(), "A finished open is still listed");
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_watched"));
    draft = apply(service, draft, rename("b", "_watched_b"));
    std::optional<CommitResult> committed;
    std::exception_ptr failure;
    std::jthread worker([&] {
        try { committed = service.commit(opened.handle, request(draft, "watched")); }
        catch (...) { failure = std::current_exception(); }
    });
    {
        std::unique_lock lock(mutex);
        require(wake.wait_for(lock, std::chrono::seconds(60), [&] { return reached; }), "The commit did not reach publication");
    }
    // The project mutex is held by the commit; this call must not wait for it.
    const auto rows = service.activity();
    { std::lock_guard lock(mutex); release = true; }
    wake.notify_all();
    worker.join();
    if (failure) std::rethrow_exception(failure);
    require(rows.size() == 1, "The running commit was not listed");
    const auto& row = rows[0];
    require(row.method == "draft.commit" && row.project == opened.handle.value && row.path.empty()
        && row.operation_id == "watched" && row.phase == "writing receipt" && row.seconds < 60,
        "The commit row was wrong: " + row.method + " " + row.phase);
    require(committed && committed->status == OperationStatus::Committed, "The watched commit did not finish");
    require(service.activity().empty(), "A finished commit is still listed");
}

// The phases a commit and an open report, with counts where they have them.
void activity_phases_of_a_commit_and_open()
{
    Fixture fixture;
    std::vector<std::string> phases;
    std::mutex mutex;
    MappingService* watched = nullptr;
    const auto look = [&] {
        if (!watched) return;
        for (const auto& row : watched->activity()) {
            std::lock_guard lock(mutex);
            auto text = row.method + ":" + row.phase;
            if (row.total) text += " " + std::to_string(row.completed) + "/" + std::to_string(*row.total);
            if (phases.empty() || phases.back() != text) phases.push_back(text);
        }
    };
    const auto hook = [&](ServicePoint point) {
        if (point == ServicePoint::JournalVerifying || point == ServicePoint::IntentStored
            || point == ServicePoint::PreparedStored || point == ServicePoint::BeforePublish) look();
    };
    {
        MappingService service(fixture.roots(), {}, hook);
        watched = &service;
        const auto opened = fixture.open(service);
        auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_phase"));
        (void)service.commit(opened.handle, request(draft, "phases"));
        watched = nullptr;
    }
    // A new service checks the committed entry while it opens the project.
    {
        MappingService service(fixture.roots(), {}, hook);
        watched = &service;
        (void)fixture.open(service);
        watched = nullptr;
    }
    const std::vector<std::string> expected{"draft.commit:replaying operations 0/1", "draft.commit:writing receipt",
                                            "project.open:checking operation journal 0/1"};
    std::string seen;
    for (const auto& phase : phases) seen += phase + "; ";
    require(phases == expected, "The phases were wrong: " + seen);
}

void external_advance_between_prepare_and_publish()
{
    Fixture fixture;
    bool advance = true;
    MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
        if (point == ServicePoint::BeforePublish && advance) {
            advance = false; external_commit(fixture, rename("b", "_external"));
        }
    });
    const auto opened = fixture.open(service);
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_ours"));
    const auto original = request(draft, "uncertain");
    const auto result = service.commit(opened.handle, original);
    require(result.status == OperationStatus::Unknown && service.draft_info(draft.handle).generation == draft.generation,
        "External publication race was not retained as an unknown outcome");
    const auto current = load_project(fixture.project_path);
    require(record(current.symbols, "a").name == "_a" && record(current.symbols, "b").name == "_external",
        "The stale prepared commit overwrote the external writer");
    refuses([&] { (void)service.apply(draft.handle, draft.generation, rename("a", "_blocked"), "Blocked"); }, ServiceErrorCode::MutationFrozen);
    require(service.commit(opened.handle, original).status == OperationStatus::Unknown,
        "An uncertain retry repeated its intent");
    require(service.reconcile(opened.handle, original.operation_id).status == OperationStatus::Unknown,
        "An external advance was falsely declared not committed");
    require(service.abandon_unknown(opened.handle, original.operation_id).status == OperationStatus::Abandoned,
        "Explicit uncertainty abandonment was not retained");
    draft = service.rebase(draft.handle, draft.generation).draft;
    const auto after = service.commit(opened.handle, request(draft, "replacement-id"));
    require(after.status == OperationStatus::Committed && record(load_project(fixture.project_path).symbols, "b").name == "_external",
        "Explicit rebase lost the external writer after abandonment");
}

void external_same_after_is_unknown()
{
    for (const bool historical : {false, true}) {
        Fixture fixture;
        const auto original = load_project_snapshot(fixture.project_path);
        const auto intended = rename("a", "_same_after");
        if (historical) {
            external_commit(fixture, intended);
            external_commit(fixture, rename("a", "_a"));
            require(load_project(fixture.project_path).digest == original.project().digest, "Historical receipt fixture did not return to its before bytes");
        }
        bool once = true;
        MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
            if (point != ServicePoint::BeforePublish || !once) return;
            once = false;
            if (historical) external_commit(fixture, rename("a", "_intermediate"));
            external_commit(fixture, intended);
        });
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), intended);
        const auto original_request = request(draft, historical ? "historical-same-after" : "external-same-after");
        const auto result = service.commit(opened.handle, original_request);
        require(result.status == OperationStatus::Unknown && service.draft_info(draft.handle).generation == draft.generation,
            "An external same-after content receipt was attributed to this service request");
        require(service.reconcile(opened.handle, original_request.operation_id).status == OperationStatus::Unknown,
            "Receipt reuse falsely completed an unattributed request");
        const auto count = service.history(opened.handle).total;
        require(service.commit(opened.handle, original_request).status == OperationStatus::Unknown
            && service.history(opened.handle).total == count, "An unattributed matching retry published again");
        refuses([&] { (void)service.begin_draft(opened.snapshot.handle); }, ServiceErrorCode::MutationFrozen);
    }
}

void published_inverse_reconciliation()
{
    Fixture fixture;
    bool inverse = true;
    MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
        if (point == ServicePoint::Published && inverse) {
            inverse = false;
            external_commit(fixture, rename("a", "_a"));
            throw std::runtime_error("reply lost after an external inverse");
        }
    });
    const auto opened = fixture.open(service);
    const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_published_then_reversed"));
    const auto original = request(draft, "published-inverse");
    const auto unknown = service.commit(opened.handle, original);
    require(unknown.status == OperationStatus::Unknown && record(load_project(fixture.project_path).symbols, "a").name == "_a",
        "A matching before snapshot concealed a successful service publication and its receipt");
    require(service.reconcile(opened.handle, original.operation_id).status == OperationStatus::Unknown,
        "Published then reversed was declared not committed");
    external_commit(fixture, rename("a", "_published_then_reversed"));
    const auto confirmed = service.reconcile(opened.handle, original.operation_id);
    require(confirmed.status == OperationStatus::Committed && confirmed.snapshot,
        "Owned publication proof did not reconcile the restored after snapshot");
    refuses([&] { (void)service.draft_info(draft.handle); }, ServiceErrorCode::InvalidHandle);
    require(service.commit(opened.handle, original).status == OperationStatus::Committed,
        "Retry after reconciliation did not return the retained outcome");
}

void reconcile_preserves_later_preparation()
{
    Fixture fixture;
    std::atomic<bool> block = false;
    std::latch entered(1), release(1);
    bool inverse = true;
    MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
        if (point == ServicePoint::DraftPreparing && block.exchange(false)) { entered.count_down(); release.wait(); }
        if (point == ServicePoint::Published && inverse) {
            inverse = false; external_commit(fixture, rename("a", "_a"));
            throw std::runtime_error("reply lost after inverse");
        }
    });
    const auto opened = fixture.open(service);
    auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_owned"));
    const auto original = request(draft, "later-preparation");
    block = true;
    DraftInfo later;
    std::exception_ptr preparation_error;
    std::thread preparing([&] {
        try { later = apply(service, draft, rename("b", "_later")); }
        catch (...) { preparation_error = std::current_exception(); }
    });
    entered.wait();
    std::optional<CommitResult> uncertain;
    std::exception_ptr publication_error;
    try { uncertain = service.commit(opened.handle, original); }
    catch (...) { publication_error = std::current_exception(); }
    release.count_down(); preparing.join();
    if (publication_error) std::rethrow_exception(publication_error);
    if (preparation_error) std::rethrow_exception(preparation_error);
    require(uncertain && uncertain->status == OperationStatus::Unknown && later.generation > draft.generation,
        "Later in-flight preparation did not survive the uncertain publication");
    external_commit(fixture, rename("a", "_owned"));
    require(service.reconcile(opened.handle, original.operation_id).status == OperationStatus::Committed,
        "Restored after snapshot did not reconcile the owned publication");
    require(service.draft_info(later.handle).generation == later.generation,
        "Reconciliation consumed a draft with subsequent edits");
    { auto context = service.read(later.handle, later.generation); require(record(context.project().symbols, "b").name == "_later", "Reconciliation discarded later intent"); }
}

void restart_requires_owned_return_proof()
{
    for (const bool no_change : {false, true}) {
        Fixture fixture;
        CommitRequest original;
        {
            MappingService service(fixture.roots());
            const auto opened = fixture.open(service);
            auto draft = service.begin_draft(opened.snapshot.handle);
            if (!no_change) draft = apply(service, draft, rename("a", "_after"));
            original = request(draft, no_change ? "missing-noop-proof" : "missing-proof");
            require(service.commit(opened.handle, original).status == OperationStatus::Committed, "Missing-proof fixture did not publish");
        }
        const auto path = fixture.project_path / ".local" / "diffzilla" / "service" / "operations"
            / (sha256(original.operation_id) + ".json");
        std::ifstream input(path, std::ios::binary); auto ledger = Json::parse(input); input.close();
        // A committed entry whose publication was never returned to its caller.
        ledger["publication_returned"] = false;
        write(path, ledger.dump() + '\n');
        {
            MappingService restarted(fixture.roots());
            const auto opened = fixture.open(restarted);
            require(opened.mutation_frozen && restarted.operation_status(opened.handle, original.operation_id).status == OperationStatus::Unknown,
                "Restart attributed an after digest or no-op to a request without owned return proof");
            require(restarted.commit(opened.handle, original).status == OperationStatus::Unknown,
                "Missing-proof retry published again");
        }
        // Version 1 entries, which had no return proof at all, are no longer read: the project stays frozen.
        ledger["version"] = 1; ledger.erase("publication_returned");
        write(path, ledger.dump() + '\n');
        MappingService restarted(fixture.roots());
        require(fixture.open(restarted).mutation_frozen, "A version 1 operation journal entry was read");
    }
}

void ancestor_fence()
{
    Fixture fixture;
    TemporaryDirectory outside;
    MappingService service(fixture.roots());
    const auto opened = fixture.open(service);
    const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_receipt"));
    const auto original = request(draft, "ancestor-probe");
    const auto committed = service.commit(opened.handle, original);
    const auto clone = outside.path / "project";
    save_project_new(load_project(fixture.project_path), clone);
    fs::create_directories(clone / ".local" / "diffzilla");
    fs::copy(fixture.project_path / ".local" / "diffzilla" / "history",
             clone / ".local" / "diffzilla" / "history", fs::copy_options::recursive);
    const auto moved = fs::path(fixture.directory.path.native() + fs::path("-moved").native());
    std::error_code error;
    fs::rename(fixture.directory.path, moved, error);
    if (error) { std::cout << "Ancestor-link regression skipped: directory rename is unavailable\n"; return; }
    fs::create_directory_symlink(outside.path, fixture.directory.path, error);
    if (error) {
        fs::rename(moved, fixture.directory.path);
        std::cout << "Ancestor-link regression skipped: directory symlink is unavailable\n";
        return;
    }
    std::exception_ptr failure;
    try {
        refuses([&] { (void)service.receipt(opened.handle, committed.receipt_id); }, ServiceErrorCode::InvalidPath);
        refuses([&] { (void)service.history(opened.handle); }, ServiceErrorCode::InvalidPath);
        refuses([&] { (void)service.reconcile(opened.handle, original.operation_id); }, ServiceErrorCode::InvalidPath);
    } catch (...) { failure = std::current_exception(); }
    fs::remove(fixture.directory.path);
    fs::rename(moved, fixture.directory.path);
    if (failure) std::rethrow_exception(failure);
}

void recovered_and_unprovable_outcomes()
{
    Fixture fixture;
    CommitRequest unknown_request;
    {
        bool fail_once = true;
        MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
            if (point == ServicePoint::Published && fail_once) { fail_once = false; throw std::runtime_error("lost commit reply"); }
        });
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_recovered"));
        const auto recovered = service.commit(opened.handle, request(draft, "recovered"));
        require(recovered.status == OperationStatus::Committed, "A matching native receipt was not reconciled");
    }
    {
        bool advance_once = true;
        MappingService service(fixture.roots(), {}, [&](ServicePoint point) {
            if (point == ServicePoint::Published && advance_once) {
                advance_once = false; external_commit(fixture, rename("b", "_advanced"));
                throw std::runtime_error("reply lost after an external advance");
            }
        });
        const auto opened = fixture.open(service);
        const auto draft = apply(service, service.begin_draft(opened.snapshot.handle), rename("a", "_published"));
        unknown_request = request(draft, "advanced-after-publication");
        const auto unknown = service.commit(opened.handle, unknown_request);
        require(unknown.status == OperationStatus::Unknown && service.draft_info(draft.handle).dirty,
            "Externally advanced publication was falsely declared complete");
    }
    MappingService restarted(fixture.roots());
    const auto reopened = fixture.open(restarted);
    require(reopened.mutation_frozen
        && restarted.commit(reopened.handle, unknown_request).status == OperationStatus::Unknown,
        "Restart repeated an externally advanced uncertain operation");
    const auto view = restarted.open_view(reopened.snapshot.handle);
    { auto context = restarted.read(view); require(record(context.project().symbols, "b").name == "_advanced", "Frozen project cannot be read"); }
    refuses([&] { (void)restarted.begin_draft(reopened.snapshot.handle); }, ServiceErrorCode::MutationFrozen);
    (void)restarted.abandon_unknown(reopened.handle, unknown_request.operation_id);
    require(!restarted.draft_info(restarted.begin_draft(reopened.snapshot.handle).handle).dirty,
        "Explicit abandonment did not thaw mutation");
}

void function_saved_capture_and_atomic_history()
{
    FunctionFixture fixture;
    const std::string operation = "function-saved-commit";
    {
        MappingService service(fixture.roots()); const auto opened = fixture.open(service);
        const auto view = service.open_view(opened.snapshot.handle);
        auto draft = service.begin_draft(opened.snapshot.handle);
        const auto before = service.preview(draft.handle, draft.generation, "Before discovery").changes.after_digest();
        const auto proposal = service.discover(view, Rva{0x1000});
        require(proposal.complete && proposal.safe_layout && proposal.primary.end == 0x1028 && proposal.tables == 1
            && proposal.table_destinations == 2 && proposal.base_digest == proposal.input_digest
            && proposal.source == FunctionSource::SavedView && proposal.source_generation == 0,
            "Saved discovery lost compact native facts");
        same_draft(draft, service.draft_info(draft.handle));
        require(before == service.preview(draft.handle, draft.generation, "After discovery").changes.after_digest(),
            "Discovery changed metadata or effective draft");
        for (const auto collection : {FunctionCollection::Executable, FunctionCollection::Alignment,
                FunctionCollection::Tables, FunctionCollection::TableDestinations, FunctionCollection::Edges,
                FunctionCollection::Exits, FunctionCollection::Detached, FunctionCollection::Reused,
                FunctionCollection::Frontier, FunctionCollection::Diagnostics}) {
            const auto first = service.function_results(proposal.handle, collection, {0, 1});
            std::size_t offset = 0;
            for (;;) {
                const auto page = service.function_results(proposal.handle, collection, {offset, 1});
                require(page.total == first.total && page.offset == offset && page.entries.size() <= 1,
                    "Immutable function evidence paging changed");
                offset += page.entries.size();
                if (!page.next_offset) break;
                require(*page.next_offset == offset, "Function evidence skipped an offset");
            }
            require(offset == first.total && service.function_results(proposal.handle, collection, {offset, 1}).entries.empty(),
                "Function evidence omitted rows or rejected empty final page");
            refuses([&] { service.function_results(proposal.handle, collection, {offset + 1, 1}); }, ServiceErrorCode::LimitExceeded);
        }
        const auto destinations = service.function_results(proposal.handle, FunctionCollection::TableDestinations);
        require(std::get<FunctionTableDestinationRow>(destinations.entries[0]).target == Rva{0x1010}
            && std::get<FunctionTableDestinationRow>(destinations.entries[1]).target == Rva{0x1018},
            "Table destinations were not independently flattened");
        service.close_view(view); service.close_snapshot(opened.snapshot.handle); service.close_project(opened.handle);
        const auto alias = fixture.open(service);
        require(service.function_list(alias.handle).total == 1 && service.function_info(proposal.handle).entry == Rva{0x1000},
            "Closing source handles lost the recoverable proposal");
        auto review = function_review(); review.size = 1;
        const auto promoted = service.promote_function(draft.handle, draft.generation, proposal.handle, review, "Reviewed inline function");
        draft = promoted.draft;
        require(promoted.definition.changed && promoted.operation.changed && draft.generation == 2
            && draft.undo == std::vector<std::string>{"Reviewed inline function"} && draft.redo.empty(),
            "Promotion was not one described draft group");
        {
            auto read = service.read(draft.handle, draft.generation); const auto& model = read.project();
            require(model.contributions.size() == 1 && model.symbols.size() == 1 && model.references.size() == 3
                && model.contributions[0].size == 0x28 && model.symbols[0].size == 1,
                "Promotion dropped inline ownership, scan records or independent symbol size");
            const auto& ids = promoted.operation.effects.at(0).created_ids;
            for (const auto& c : model.contributions) require(std::ranges::find(ids, c.id) != ids.end(), "Effect omitted contribution");
            for (const auto& s : model.symbols) require(std::ranges::find(ids, s.id) != ids.end(), "Effect omitted symbol");
            for (const auto& r : model.references) require(r.state == ReferenceState::Accepted
                && std::ranges::find(ids, r.id) != ids.end(), "Effect omitted or accepted reference");
            for (const auto& table : model.extra_tables) for (const auto& row : table.rows)
                if (!row.empty()) require(std::ranges::find(ids, row[0]) != ids.end(), "Effect omitted auxiliary scan identity");
        }
        service.close_function(proposal.handle);
        refuses([&] { service.function_info(proposal.handle); }, ServiceErrorCode::InvalidHandle);
        require(service.function_list(alias.handle).total == 0, "Closed proposal remained listed");
        draft = service.undo(draft.handle, draft.generation);
        require(!draft.dirty && draft.undo.empty() && draft.redo == std::vector<std::string>{"Reviewed inline function"},
            "Undo failed to remove complete group");
        { auto read = service.read(draft.handle, draft.generation); require(read.project().contributions.empty()
            && read.project().symbols.empty() && read.project().references.empty(), "Undo left promotion effects"); }
        draft = service.redo(draft.handle, draft.generation);
        draft = apply(service, draft, module_name("renamed module"));
        (void)service.check(draft.handle, draft.generation);
        const auto preview = service.preview(draft.handle, draft.generation, "Promotion with later edit");
        require(preview.changes.before_digest() == draft.base_digest, "Promotion changed saved base");
        const auto committed = service.commit(alias.handle, request(draft, operation));
        require(committed.status == OperationStatus::Committed && committed.after_digest == preview.changes.after_digest(),
            "Closed proposal broke later-edit replay/commit");
        refuses([&] { service.draft_info(draft.handle); }, ServiceErrorCode::InvalidHandle);
    }
    MappingService restarted(fixture.roots()); const auto reopened = fixture.open(restarted);
    require(!reopened.mutation_frozen && restarted.operation_status(reopened.handle, operation).status == OperationStatus::Committed,
        "Restart could not parse compact promotion ledger");
    const auto saved = load_project(fixture.project_path);
    require(saved.contributions.size() == 1 && saved.references.size() == 3 && saved.modules[0].name == "renamed module",
        "Restart lost sealed promotion or later edits");
    require(restarted.function_list(reopened.handle).total == 0, "Restart persisted transient handles");
}

void function_dirty_capture_and_generation_fences()
{
    FunctionFixture fixture; MappingService service(fixture.roots()); const auto opened = fixture.open(service);
    const auto view = service.open_view(opened.snapshot.handle); const auto saved = service.discover(view, Rva{0x1000});
    auto draft = service.begin_draft(opened.snapshot.handle); draft = apply(service, draft, module_name("dirty prefix"));
    const auto dirty = service.discover(draft.handle, draft.generation, Rva{0x1000});
    require(dirty.source == FunctionSource::Draft && dirty.source_generation == draft.generation
        && dirty.base_digest == draft.base_digest && dirty.input_digest != dirty.base_digest
        && dirty.input_digest == service.preview(draft.handle, draft.generation, "Effective input").changes.after_digest(),
        "Dirty discovery confused effective state and saved base");
    same_draft(draft, service.draft_info(draft.handle));
    refuses([&] { service.promote_function(draft.handle, draft.generation, saved.handle, function_review(), "Wrong saved input"); }, ServiceErrorCode::Conflict);
    const auto other = service.begin_draft(opened.snapshot.handle);
    refuses([&] { service.promote_function(other.handle, other.generation, dirty.handle, function_review(), "Wrong original draft"); }, ServiceErrorCode::InvalidHandle);
    draft = service.undo(draft.handle, draft.generation); draft = service.redo(draft.handle, draft.generation);
    refuses([&] { service.promote_function(draft.handle, draft.generation, dirty.handle, function_review(), "Identical bytes stale generation"); }, ServiceErrorCode::StaleGeneration);
    const auto fresh = service.discover(draft.handle, draft.generation, Rva{0x1000});
    require(fresh.input_digest == dirty.input_digest, "Undo/redo failed to restore exact dirty input");
    draft = service.promote_function(draft.handle, draft.generation, fresh.handle, function_review(), "Promote dirty prefix").draft;
    service.close_function(fresh.handle);
    draft = service.rebase(draft.handle, draft.generation).draft;
    require(draft.undo.size() == 2 && draft.undo[0] == "Fixture edit" && draft.undo[1] == "Promote dirty prefix",
        "Exact-prefix replay lost preceding intent");
    const auto outcome = service.commit(opened.handle, request(draft, "dirty-prefix-function"));
    require(outcome.status == OperationStatus::Committed && load_project(fixture.project_path).modules[0].name == "dirty prefix",
        "Dirty-source sealed replay failed ordinary commit");
    require(service.function_info(dirty.handle).input_digest == dirty.input_digest, "Commit consumption made evidence unreadable");
    auto new_draft = service.begin_draft(outcome.snapshot->handle);
    refuses([&] { service.promote_function(new_draft.handle, new_draft.generation, saved.handle, function_review(), "Advanced saved base"); }, ServiceErrorCode::Conflict);
    service.discard(new_draft.handle, new_draft.generation); service.discard(other.handle, other.generation);
}

void function_atomic_refusals_and_limits()
{
    FunctionFixture fixture; MappingService service(fixture.roots()); const auto opened = fixture.open(service);
    auto draft = service.begin_draft(opened.snapshot.handle);
    draft = apply(service, draft, module_name("redo prefix")); draft = service.undo(draft.handle, draft.generation);
    const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1000});
    const auto digest = service.preview(draft.handle, draft.generation, "Failure guard").changes.after_digest();
    auto missing = function_review(); missing.module_id = "missing";
    bool rejected = false;
    try { service.promote_function(draft.handle, draft.generation, proposal.handle, missing, "Missing module"); }
    catch (const ValidationError&) { rejected = true; }
    require(rejected, "Invalid native promotion was accepted"); same_draft(draft, service.draft_info(draft.handle));
    auto enlarged = function_review(); enlarged.end = 0x1029;
    rejected = false;
    try { service.promote_function(draft.handle, draft.generation, proposal.handle, enlarged, "Unacknowledged edited extent"); }
    catch (const QueryError& e) { rejected = e.code() == QueryErrorCode::InvalidDefinition; }
    require(rejected, "Edited extent escaped native uncertainty review"); same_draft(draft, service.draft_info(draft.handle));
    auto foreign = function_review(); foreign.detached_roots = {Rva{0x1100}};
    refuses([&] { service.promote_function(draft.handle, draft.generation, proposal.handle, foreign, "Foreign root"); }, ServiceErrorCode::InvalidRequest);
    foreign.detached_roots.assign(9, Rva{0x1100});
    refuses([&] { service.promote_function(draft.handle, draft.generation, proposal.handle, foreign, "Too many roots"); }, ServiceErrorCode::LimitExceeded);
    refuses([&] { service.promote_function(draft.handle, draft.generation, FunctionProposalHandle{"made-up"}, function_review(), "Forged proposal"); }, ServiceErrorCode::InvalidHandle);
    bool response_refused = false;
    try { service.promote_function(draft.handle, draft.generation, proposal.handle, function_review(), "Oversized reply", nullptr,
        [&](const DraftPromotionResult& planned) { require(planned.operation.effects[0].created_ids.size() >= 5,
            "Response preflight received incomplete effects"); throw ServiceError(ServiceErrorCode::LimitExceeded, "Test response cap"); }); }
    catch (const ServiceError& e) { response_refused = e.code() == ServiceErrorCode::LimitExceeded; }
    require(response_refused, "Response preflight failed before-adoption check"); same_draft(draft, service.draft_info(draft.handle));
    std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
    rejected = false;
    try { service.promote_function(draft.handle, draft.generation, proposal.handle, function_review(), "Cancelled", &cancelled); }
    catch (const TaskCancelled&) { rejected = true; }
    require(rejected, "Cancelled private promotion was accepted"); same_draft(draft, service.draft_info(draft.handle));
    require(digest == service.preview(draft.handle, draft.generation, "Still unchanged").changes.after_digest(), "Failed promotion changed model");
    draft = service.redo(draft.handle, draft.generation);
    require(draft.undo.size() == 1 && draft.redo.empty(), "Failed promotion destroyed original redo");
    DiscoveryLimits bad; bad.bytes = 0; const auto view = service.open_view(opened.snapshot.handle);
    refuses([&] { service.discover(view, Rva{0x1000}, bad); }, ServiceErrorCode::LimitExceeded);
    bad = {}; ++bad.proof_steps;
    refuses([&] { service.discover(draft.handle, draft.generation, Rva{0x1000}, bad); }, ServiceErrorCode::LimitExceeded);
    refuses([&] { service.function_results(proposal.handle, FunctionCollection::Edges, {0, 257}); }, ServiceErrorCode::LimitExceeded);
    refuses([&] { service.function_results(proposal.handle, static_cast<FunctionCollection>(100)); }, ServiceErrorCode::InvalidRequest);
}

void function_changed_base_and_foreign_coordinators()
{
    FunctionFixture fixture; MappingService service(fixture.roots()); const auto opened = fixture.open(service);
    auto draft = service.begin_draft(opened.snapshot.handle); const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1000});
    draft = service.promote_function(draft.handle, draft.generation, proposal.handle, function_review(), "Reviewed function").draft;
    service.close_function(proposal.handle);
    ProjectEditor writer(load_project_snapshot(fixture.project_path));
    (void)apply_operations(writer, module_name("external advance"), "External module edit");
    auto changes = writer.prepare_save("External save"); const auto saved = commit_project_changes(writer.base(), changes); writer.mark_saved(saved.snapshot);
    refuses([&] { service.rebase(draft.handle, draft.generation); }, ServiceErrorCode::Conflict);
    same_draft(draft, service.draft_info(draft.handle));
    refuses([&] { service.commit(opened.handle, request(draft, "advanced-promotion")); }, ServiceErrorCode::Conflict);
    same_draft(draft, service.draft_info(draft.handle));
    require(load_project(fixture.project_path).contributions.empty(), "Changed-base promotion published stale seal");
    auto clean = service.begin_draft(service.refresh(opened.handle).handle);
    const auto current = service.discover(clean.handle, clean.generation, Rva{0x1000});
    const auto copy_path = fixture.directory.path / "copy"; save_project_new(load_project(fixture.project_path), copy_path);
    const auto copy = service.open_project(copy_path, fixture.image_path); const auto foreign = service.begin_draft(copy.snapshot.handle);
    refuses([&] { service.promote_function(foreign.handle, foreign.generation, current.handle, function_review(), "Wrong coordinator"); }, ServiceErrorCode::InvalidHandle);
    service.discard(clean.handle, clean.generation);
    require(service.function_results(current.handle, FunctionCollection::Tables).total == 1, "Discard lost owned evidence");
    refuses([&] { service.promote_function(clean.handle, clean.generation, current.handle, function_review(), "Discarded source"); }, ServiceErrorCode::InvalidHandle);
}

void function_detached_effects_and_short_edge_rollback()
{
    for (const bool short_edge : {true, false}) {
        auto bytes = testing::switch_bytes(); std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0xcc});
        bytes[0x200] = std::byte{0xc3}; bytes[0x220] = short_edge ? std::byte{0xeb} : std::byte{0xe9};
        if (short_edge) bytes[0x221] = std::byte{0xde}; else testing::put32(bytes, 0x221, 0xffffffdbu);
        FunctionFixture fixture(std::move(bytes)); MappingService service(fixture.roots()); const auto opened = fixture.open(service);
        auto draft = service.begin_draft(opened.snapshot.handle); const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1020});
        require(proposal.detached == 1, "Detached fixture did not retain native root");
        auto review = function_review("detached"); review.review_uncertainty = true; review.detached_roots = {Rva{0x1000}};
        auto duplicate = review; duplicate.detached_roots.push_back(Rva{0x1000});
        refuses([&] { service.promote_function(draft.handle, draft.generation, proposal.handle, duplicate, "Duplicate root"); }, ServiceErrorCode::InvalidRequest);
        if (short_edge) {
            bool refused = false; try { service.promote_function(draft.handle, draft.generation, proposal.handle, review, "Short edge"); }
            catch (const ValidationError&) { refused = true; }
            require(refused, "Detached short edge escaped native gate"); same_draft(draft, service.draft_info(draft.handle));
            auto read = service.read(draft.handle, draft.generation); require(read.project().contributions.empty()
                && read.project().references.empty(), "Short-edge failure left detached effects");
        } else {
            const auto made = service.promote_function(draft.handle, draft.generation, proposal.handle, review, "Detached rel32"); draft = made.draft;
            { auto read = service.read(draft.handle, draft.generation); const auto& model = read.project();
                require(model.contributions.size() == 2 && model.references.size() == 1 && model.references[0].state == ReferenceState::Accepted,
                    "Detached promotion dropped allocation or accepted reference");
                for (const auto& c : model.contributions) require(std::ranges::find(made.operation.effects[0].created_ids, c.id)
                    != made.operation.effects[0].created_ids.end(), "Detached allocation omitted from effect accounting"); }
            service.close_function(proposal.handle); draft = service.undo(draft.handle, draft.generation); draft = service.redo(draft.handle, draft.generation);
            require(service.commit(opened.handle, request(draft, "detached-function")).status == OperationStatus::Committed,
                "Detached closed-proposal replay failed");
        }
    }
    auto bytes = testing::switch_bytes(); testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x200000);
    FunctionFixture large(std::move(bytes)); MappingService service(large.roots()); const auto opened = large.open(service);
    auto draft = service.begin_draft(opened.snapshot.handle); const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1000});
    auto review = function_review(); review.end = 0x101001; review.review_uncertainty = true;
    refuses([&] { service.promote_function(draft.handle, draft.generation, proposal.handle, review, "Oversized edited allocation"); }, ServiceErrorCode::LimitExceeded);
    same_draft(draft, service.draft_info(draft.handle));
}

void function_budget_admission_and_reclamation()
{
    for (int dimension = 0; dimension != 5; ++dimension) {
        FunctionFixture fixture; ServiceLimits limits;
        if (dimension == 0) limits.function_evidence_bytes = 1;
        if (dimension == 1) limits.function_retained_bytes = 1;
        if (dimension == 2) limits.function_staging_bytes = 1;
        if (dimension == 3) limits.function_row_bytes = 1;
        if (dimension == 4) limits.function_page_bytes = 1;
        MappingService service(fixture.roots(), limits); const auto opened = fixture.open(service); const auto view = service.open_view(opened.snapshot.handle);
        for (int attempt = 0; attempt != 2; ++attempt) {
            refuses([&] { service.discover(view, Rva{0x1000}); }, ServiceErrorCode::LimitExceeded);
            if (dimension != 4) require(service.function_list(opened.handle, {0, 1}).total == 0,
                "Failed discovery leaked a registry handle");
        }
    }
    FunctionFixture fixture; ServiceLimits limits; limits.function_proposals = 1; limits.function_proposals_per_project = 1;
    MappingService service(fixture.roots(), limits); const auto opened = fixture.open(service); const auto view = service.open_view(opened.snapshot.handle);
    const auto first = service.discover(view, Rva{0x1000});
    refuses([&] { service.discover(view, Rva{0x1000}); }, ServiceErrorCode::LimitExceeded);
    service.close_function(first.handle);
    std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
    bool cancelled = false; try { service.discover(view, Rva{0x1000}, {}, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && service.function_list(opened.handle).total == 0, "Cancelled analysis leaked count or model budget");
    const auto second = service.discover(view, Rva{0x1000}); service.close_function(second.handle);
    FunctionFixture retained_fixture; ServiceLimits retained_limits; retained_limits.function_retained_bytes = 32 * 1024;
    retained_limits.function_proposals = 32; retained_limits.function_proposals_per_project = 32;
    MappingService retained(retained_fixture.roots(), retained_limits); const auto retained_project = retained_fixture.open(retained);
    const auto retained_view = retained.open_view(retained_project.snapshot.handle);
    auto install = [&] {
        auto d = retained.begin_draft(retained_project.snapshot.handle);
        auto p = retained.discover(retained_view, Rva{0x1000});
        d = retained.promote_function(d.handle, d.generation, p.handle, function_review(), "Retained seal").draft;
        retained.close_function(p.handle); return d;
    };
    auto sealed = install(); auto undone = retained.undo(sealed.handle, sealed.generation);
    auto fill_retained = [&] {
        std::vector<FunctionProposalHandle> pressure; bool full = false;
        for (std::size_t attempt = 0; attempt != retained_limits.function_proposals; ++attempt) {
            try { pressure.push_back(retained.discover(retained_view, Rva{0x1000}).handle); }
            catch (const ServiceError& e) { require(e.code() == ServiceErrorCode::LimitExceeded, e.what()); full = true; break; }
        }
        require(full && pressure.size() < retained_limits.function_proposals,
            "Retained input/seal bytes, not handle count, must enforce custom model budget");
        const auto count = pressure.size();
        for (const auto& p : pressure) retained.close_function(p);
        return count;
    };
    const auto with_undone_seal = fill_retained();
    retained.discard(undone.handle, undone.generation);
    const auto after_discard = fill_retained();
    require(after_discard > with_undone_seal, "Discard did not release undone sealed-model charge");
    sealed = install(); undone = retained.undo(sealed.handle, sealed.generation);
    undone = apply(retained, undone, module_name("Drop promotion redo"));
    require(undone.redo.empty(), "Ordinary edit retained promotion redo");
    require(fill_retained() == after_discard, "Dropping promotion redo did not release sealed-model charge");
    retained.discard(undone.handle, undone.generation);
    sealed = install();
    require(retained.commit(retained_project.handle, request(sealed, "retained-charge-commit")).status == OperationStatus::Committed,
        "Retained seal could not be committed");
    require(fill_retained() == after_discard, "Matching commit consumption did not release sealed-model charge");
}

void function_private_analysis_and_promotion_races()
{
    FunctionFixture fixture; ServiceLimits limits; limits.function_operations = 1;
    MappingService service(fixture.roots(), limits); const auto opened = fixture.open(service);
    auto draft = service.begin_draft(opened.snapshot.handle);
    std::latch captured(1), release(1); std::atomic<bool> capture_announced = false;
    std::exception_ptr error; std::optional<FunctionProposalInfo> proposal;
    NativeTaskControl control; control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "function-captured") {
            if (!capture_announced.exchange(true)) captured.count_down(); release.wait();
        }
    };
    std::jthread worker([&] { try { proposal = service.discover(draft.handle, draft.generation, Rva{0x1000}, {}, &control); }
        catch (...) { error = std::current_exception(); if (!capture_announced.exchange(true)) captured.count_down(); } });
    ReleaseLatch release_worker(release);
    captured.wait();
    if (error) { release_worker.release(); worker.join(); std::rethrow_exception(error); }
    auto changed = apply(service, draft, module_name("Concurrent capture edit"));
    refuses([&] { service.discover(changed.handle, changed.generation, Rva{0x1000}); }, ServiceErrorCode::LimitExceeded);
    service.close_snapshot(opened.snapshot.handle); service.close_project(opened.handle);
    const auto alias = fixture.open(service); require(service.function_list(alias.handle).total == 0, "Pending discovery was listed as completed");
    release_worker.release(); worker.join(); if (error) std::rethrow_exception(error);
    require(proposal && proposal->source_generation == draft.generation && service.function_list(alias.handle).total == 1,
        "Independent capture did not finish after aliases closed");
    refuses([&] { service.promote_function(changed.handle, changed.generation, proposal->handle, function_review(), "Stale capture"); }, ServiceErrorCode::StaleGeneration);
    service.close_function(proposal->handle);
    const auto fresh = service.discover(changed.handle, changed.generation, Rva{0x1000});
    std::latch applying(1), adopt(1); std::atomic<bool> apply_announced = false;
    std::optional<DraftPromotionResult> promoted;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "function-promotion") {
            if (!apply_announced.exchange(true)) applying.count_down(); adopt.wait();
        }
    };
    error = nullptr;
    std::jthread promoter([&] { try { promoted = service.promote_function(changed.handle, changed.generation, fresh.handle,
        function_review(), "Admitted before close", &control); }
        catch (...) { error = std::current_exception(); if (!apply_announced.exchange(true)) applying.count_down(); } });
    ReleaseLatch release_promoter(adopt);
    applying.wait();
    if (error) { release_promoter.release(); promoter.join(); std::rethrow_exception(error); }
    refuses([&] { service.promote_function(changed.handle, changed.generation, fresh.handle, function_review(), "Concurrent private work"); }, ServiceErrorCode::LimitExceeded);
    service.close_function(fresh.handle); require(service.function_list(alias.handle).total == 0, "Close held registry lock across promotion");
    release_promoter.release(); promoter.join(); if (error) std::rethrow_exception(error);
    require(promoted && promoted->operation.changed, "Close cancelled already-admitted promotion");
    require(service.commit(alias.handle, request(promoted->draft, "close-race-promotion")).status == OperationStatus::Committed,
        "Close-race seal depended on public lifecycle");
}

void function_two_promotions_and_deadline()
{
    FunctionFixture fixture; MappingService service(fixture.roots()); const auto opened = fixture.open(service);
    const auto draft = service.begin_draft(opened.snapshot.handle); const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1000});
    std::barrier start(3); std::atomic<int> successes = 0, stale = 0; std::exception_ptr failures[2];
    auto run = [&](int index) {
        start.arrive_and_wait();
        try { (void)service.promote_function(draft.handle, draft.generation, proposal.handle, function_review(), "Concurrent promotion"); ++successes; }
        catch (const ServiceError& e) { if (e.code() == ServiceErrorCode::StaleGeneration) ++stale; else failures[index] = std::current_exception(); }
        catch (...) { failures[index] = std::current_exception(); }
    };
    std::jthread one([&] { run(0); }), two([&] { run(1); }); start.arrive_and_wait(); one.join(); two.join();
    for (const auto& e : failures) if (e) std::rethrow_exception(e);
    require(successes == 1 && stale == 1 && service.draft_info(draft.handle).undo.size() == 1,
        "Concurrent promotions bypassed generation guard");
    FunctionFixture timeout_fixture; ServiceLimits limits; limits.function_timeout = std::chrono::seconds(1);
    limits.function_proposals = 1; limits.function_proposals_per_project = 1;
    MappingService timed(timeout_fixture.roots(), limits); const auto project = timeout_fixture.open(timed);
    const auto view = timed.open_view(project.snapshot.handle);
    NativeTaskControl slow; slow.progress = [](const NativeTaskProgress& progress) {
        if (progress.phase == "function-captured") std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    };
    bool cancelled = false; try { timed.discover(view, Rva{0x1000}, {}, &slow); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && timed.function_list(project.handle).total == 0, "Discovery deadline leaked handle");
    const auto fresh = timed.discover(view, Rva{0x1000}); auto target = timed.begin_draft(project.snapshot.handle);
    slow.progress = [](const NativeTaskProgress& progress) {
        if (progress.phase == "function-adopting") std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    };
    cancelled = false; try { timed.promote_function(target.handle, target.generation, fresh.handle, function_review(), "Deadline before adoption", &slow); }
    catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled, "Promotion deadline applied live state"); same_draft(target, timed.draft_info(target.handle));
    target = timed.promote_function(target.handle, target.generation, fresh.handle, function_review(), "Explicit review retry").draft;
    require(target.undo.size() == 1, "Cancellation retained capacity or history");
}

void function_callbacks_are_unlocked_and_fenced()
{
    FunctionFixture fixture; MappingService service(fixture.roots()); const auto opened = fixture.open(service);
    auto draft = service.begin_draft(opened.snapshot.handle);
    const auto proposal = service.discover(draft.handle, draft.generation, Rva{0x1000});
    std::size_t observations = 0;
    NativeTaskControl observer; observer.progress = [&](const NativeTaskProgress&) {
        same_draft(draft, service.draft_info(draft.handle)); ++observations;
    };
    auto result = service.promote_function(draft.handle, draft.generation, proposal.handle, function_review(), "Observed private work", &observer,
        [&](const DraftPromotionResult& planned) {
            const auto live = service.draft_info(draft.handle); same_draft(draft, live);
            require(planned.draft.generation == live.generation + 1 && planned.operation.changed,
                "Unlocked preflight did not receive planned future result");
            (void)service.preview(draft.handle, draft.generation, "Reentrant read-only preflight"); ++observations;
        });
    require(observations >= 3 && result.draft.undo.size() == 1, "Reentrant observer callbacks did not finish");
    service.close_function(proposal.handle); service.discard(result.draft.handle, result.draft.generation);
    for (const bool edit_in_preflight : {false, true}) {
        draft = service.begin_draft(opened.snapshot.handle);
        const auto original = service.discover(draft.handle, draft.generation, Rva{0x1000});
        std::optional<DraftInfo> concurrent;
        NativeTaskControl edit;
        edit.progress = [&](const NativeTaskProgress& progress) {
            if (!edit_in_preflight && progress.phase == "function-promotion")
                concurrent = apply(service, draft, module_name("Concurrent private-work edit"));
        };
        refuses([&] {
            service.promote_function(draft.handle, draft.generation, original.handle, function_review(), "Must not overwrite another edit", &edit,
                [&](const DraftPromotionResult&) {
                    if (edit_in_preflight) concurrent = apply(service, draft, module_name("Concurrent preflight edit"));
                });
        }, ServiceErrorCode::StaleGeneration);
        require(concurrent.has_value(), "Concurrent callback did not edit unlocked target");
        same_draft(*concurrent, service.draft_info(draft.handle));
        { auto read = service.read(draft.handle, concurrent->generation); require(read.project().contributions.empty()
            && read.project().references.empty() && read.project().symbols.empty(), "Stale private promotion overwrote concurrent work"); }
        service.close_function(original.handle);
        const auto fresh = service.discover(draft.handle, concurrent->generation, Rva{0x1000});
        const auto adopted = service.promote_function(draft.handle, concurrent->generation, fresh.handle, function_review(), "Fresh review after race");
        require(adopted.draft.undo.size() == 2, "Stale CAS leaked private reservation or removed concurrent history");
        service.close_function(fresh.handle); service.discard(adopted.draft.handle, adopted.draft.generation);
    }
    draft = service.begin_draft(opened.snapshot.handle);
    const auto discarded = service.discover(draft.handle, draft.generation, Rva{0x1000});
    NativeTaskControl revoke; revoke.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "function-promotion") service.discard(draft.handle, draft.generation);
    };
    refuses([&] { service.promote_function(draft.handle, draft.generation, discarded.handle, function_review(), "Discard revokes target", &revoke); },
        ServiceErrorCode::InvalidHandle);
    require(service.function_results(discarded.handle, FunctionCollection::Tables).total == 1,
        "Target discard invalidated independently owned proposal evidence");
    service.close_function(discarded.handle);
    draft = service.begin_draft(opened.snapshot.handle);
    NativeTaskControl discard_capture; discard_capture.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "function-captured") service.discard(draft.handle, draft.generation);
    };
    const auto captured = service.discover(draft.handle, draft.generation, Rva{0x1000}, {}, &discard_capture);
    require(captured.source_handle == draft.handle.value
        && service.function_results(captured.handle, FunctionCollection::TableDestinations).total == 2,
        "Discovery did not own capture after original draft closed");
    refuses([&] { service.promote_function(draft.handle, draft.generation, captured.handle, function_review(), "Closed source draft"); }, ServiceErrorCode::InvalidHandle);
    service.close_function(captured.handle);
    const auto view = service.open_view(opened.snapshot.handle);
    const auto saved = service.discover(view, Rva{0x1000});
    service.close_view(view); service.close_snapshot(opened.snapshot.handle); service.close_project(opened.handle);
    const auto alias = fixture.open(service);
    require(service.function_list(alias.handle).total == 1, "Proposal-only coordinator pin did not survive all source handles closing");
    draft = service.begin_draft(alias.snapshot.handle);
    const auto from_pin = service.promote_function(draft.handle, draft.generation, saved.handle, function_review(), "Proposal-only source lifetime");
    service.close_function(saved.handle); service.discard(from_pin.draft.handle, from_pin.draft.generation);
}

void function_full_model_staging_precedes_work()
{
    FunctionFixture fixture;
    auto source = load_project(fixture.project_path);
    for (unsigned index = 1; index != 8; ++index) {
        const auto id = "module-" + std::to_string(index);
        source.modules.push_back({id, id, id + ".obj", "modules/" + id + ".toml"});
    }
    fs::remove_all(fixture.project_path);
    save_project_new(source, fixture.project_path);
    source = load_project(fixture.project_path);
    std::string comments;
    for (unsigned line = 0; line != 128; ++line) comments += "#" + std::string(2046, 'x') + "\n";
    for (const auto& module : source.modules)
        write(fixture.project_path / module.file, source.files.at(module.file) + "\n" + comments);
    DiscoveryLimits minimal;
    minimal.bytes = minimal.instructions = minimal.blocks = minimal.edges = minimal.queue = 1;
    minimal.table_entries = minimal.tables = minimal.results = minimal.proof_steps = 1;
    {
        ServiceLimits limits; limits.function_staging_bytes = 1024;
        MappingService service(fixture.roots(), limits); const auto opened = fixture.open(service);
        const auto view = service.open_view(opened.snapshot.handle); const auto draft = service.begin_draft(opened.snapshot.handle);
        std::size_t checkpoints = 0; NativeTaskControl work; work.progress = [&](const NativeTaskProgress&) { ++checkpoints; };
        for (int attempt = 0; attempt != 2; ++attempt) {
            refuses([&] { service.discover(view, Rva{0x1000}, minimal, &work); }, ServiceErrorCode::LimitExceeded);
            refuses([&] { service.discover(draft.handle, draft.generation, Rva{0x1000}, minimal, &work); }, ServiceErrorCode::LimitExceeded);
        }
        require(checkpoints == 0 && service.function_list(opened.handle).total == 0,
            "Tiny analyzer limits bypassed full-model capture/canonicalization staging admission");
        same_draft(draft, service.draft_info(draft.handle));
    }
    {
        // Capture needs fewer simultaneous model representations than promotion's
        // canonical guards, history clone and sealed result. Budget between them.
        ServiceLimits limits; limits.function_staging_bytes = 40 * 1024 * 1024;
        MappingService service(fixture.roots(), limits); const auto opened = fixture.open(service);
        const auto view = service.open_view(opened.snapshot.handle); const auto draft = service.begin_draft(opened.snapshot.handle);
        auto proposal = service.discover(view, Rva{0x1000}, minimal);
        std::size_t checkpoints = 0; NativeTaskControl work; work.progress = [&](const NativeTaskProgress&) { ++checkpoints; };
        auto review = function_review(); review.review_uncertainty = true;
        for (int attempt = 0; attempt != 2; ++attempt)
            refuses([&] { service.promote_function(draft.handle, draft.generation, proposal.handle, review, "Full-model staging refusal", &work); },
                ServiceErrorCode::LimitExceeded);
        require(checkpoints == 0 && service.function_list(opened.handle).total == 1,
            "Promotion canonicalization/clone ran before full-model staging admission");
        same_draft(draft, service.draft_info(draft.handle));
        service.close_function(proposal.handle);
        proposal = service.discover(view, Rva{0x1000}, minimal); service.close_function(proposal.handle);
    }
}

int lease_child(const fs::path& project)
{
    try {
        MappingService service({{project.parent_path()}, {}, {}});
        (void)service.open_project(project);
        return 2;
    } catch (const ServiceError& error) { return error.code() == ServiceErrorCode::ProjectBusy ? 0 : 3; }
    catch (...) { return 4; }
}

void lease_two_processes(const fs::path& executable)
{
    Fixture fixture;
    MappingService owner(fixture.roots());
    const auto opened = fixture.open(owner);
#ifdef _WIN32
    std::wstring command = L"\"" + executable.wstring() + L"\" --lease-check \"" + fixture.project_path.wstring() + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, nullptr, &startup, &process) != 0, "Cannot start service lease child");
    CloseHandle(process.hThread);
    const auto waited = WaitForSingleObject(process.hProcess, 30000);
    if (waited != WAIT_OBJECT_0) { TerminateProcess(process.hProcess, 5); CloseHandle(process.hProcess); throw std::runtime_error("Service lease child timed out"); }
    DWORD exit_code = 99; GetExitCodeProcess(process.hProcess, &exit_code); CloseHandle(process.hProcess);
    require(exit_code == 0, "Another process acquired the service lease");
#else
    const auto child = ::fork();
    require(child >= 0, "Cannot fork service lease child");
    if (child == 0) {
        ::execl(executable.c_str(), executable.c_str(), "--lease-check", fixture.project_path.c_str(), nullptr);
        ::_exit(5);
    }
    int status = 0; require(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "Another process acquired the service lease");
#endif
    external_commit(fixture, rename("b", "_cli_still_operates"));
    require(record(load_project(fixture.project_path).symbols, "b").name == "_cli_still_operates",
        "The service lease blocked a native writer");
    owner.close_project(opened.handle);
}

void switch_v2_preview_adoption_and_replay()
{
    TemporaryDirectory directory;
    const auto bytes = testing::lifecycle_switch_bytes();
    const auto image = parse_pe(bytes);
    const auto root = directory.path / "v2-project", executable = directory.path / "v2-image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    save_project_new(testing::lifecycle_switch_project(image), root);
    const ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}};
    std::string committed_digest;
    {
        MappingService service(roots);
        const auto opened = service.open_project(root, executable);
        auto draft = service.begin_draft(opened.snapshot.handle);
        const auto before = service.draft_info(draft.handle);
        const auto view = service.open_view(opened.snapshot.handle);
        const auto ready = service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image));
        require(ready.ready && ready.refusals.empty() && ready.dependency_digest.size() == 64
            && ready.input_digest == opened.snapshot.digest && ready.base_digest == opened.snapshot.digest,
            "Pinned v2 preview lost canonical proof or exact captured identity");
        SymbolPatch reviewed; reviewed.name = "_reviewed_switch";
        const std::vector<Operation> prerequisites{SymbolOperation{"function", EditMode::Update, reviewed}};
        const auto private_ready = service.preview_switch_storage(draft.handle, draft.generation, "function",
            testing::lifecycle_switch_detail(image), prerequisites);
        require(private_ready.ready && private_ready.generation == draft.generation,
            "Reviewed private prerequisites did not produce canonical v2 detail");
        same_draft(before, service.draft_info(draft.handle));
        {
            auto read = service.read(draft.handle, draft.generation);
            require(record(read.project().symbols, "function").name == "_switch"
                && read.project().required_features.empty(), "Preview installed private prerequisites or features");
        }
        const auto refusal = service.preview_switch_storage(draft.handle, draft.generation, "function", "{}");
        require(!refusal.ready && !refusal.refusals.empty(), "Invalid preview produced a ready proof");
        same_draft(before, service.draft_info(draft.handle));
        std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
        bool cancelled = false;
        try { (void)service.preview_switch_storage(draft.handle, draft.generation, "function",
            testing::lifecycle_switch_detail(image), {}, &control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled, "Cancelled read-only preview returned ordinary refusal");
        same_draft(before, service.draft_info(draft.handle));
        auto operations = prerequisites;
        auto adoption = testing::lifecycle_switch_adoption(private_ready.detail);
        operations.insert(operations.end(), adoption.begin(), adoption.end());
        cancelled = false;
        try { (void)service.apply(draft.handle, draft.generation, operations, "Cancelled adoption", &control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled, "Synchronous apply ignored task cancellation");
        same_draft(before, service.draft_info(draft.handle));
        draft = service.apply(draft.handle, draft.generation, operations, "Adopt reviewed private proof").draft;
        refuses([&] { service.preview_switch_storage(draft.handle, before.generation, "function",
            testing::lifecycle_switch_detail(image)); }, ServiceErrorCode::StaleGeneration);
        const auto adopted = service.draft_info(draft.handle);
        RelocationPatch rejected; rejected.state = ReferenceState::Rejected;
        const std::vector<Operation> invalid{RelocationOperation{"entry0", EditMode::Update, rejected}};
        bool rejected_edit = false;
        try { (void)service.apply(draft.handle, draft.generation, invalid, "Reject dependent slot"); }
        catch (const ValidationError&) { rejected_edit = true; }
        require(rejected_edit, "Dependent native edit bypassed v2 proof replay");
        same_draft(adopted, service.draft_info(draft.handle));
        draft = service.undo(draft.handle, draft.generation);
        {
            auto read = service.read(draft.handle, draft.generation);
            require(read.project().schema_version == 1 && read.project().required_features.empty(),
                "Service Undo did not restore schema/features atomically");
        }
        draft = service.redo(draft.handle, draft.generation);
        const auto repair_before = service.draft_info(draft.handle);
        SymbolPatch repair; repair.display_name = "Reviewed display name";
        const std::vector<Operation> repair_prerequisites{SymbolOperation{"function", EditMode::Update, repair}};
        const auto repaired = service.preview_switch_storage(draft.handle, draft.generation, "function",
            testing::lifecycle_switch_detail(image), repair_prerequisites);
        require(repaired.ready && repaired.dependency_digest != private_ready.dependency_digest,
            "Private preview could not replace an existing owner proof after reviewed dependency edits");
        same_draft(repair_before, service.draft_info(draft.handle));
        auto repair_operations = repair_prerequisites;
        repair_operations.emplace_back(MetadataOperation{MetadataKind::Evidence, "switch-proof", EditMode::Update,
            {{"detail", repaired.detail}}});
        draft = service.apply(draft.handle, draft.generation, repair_operations, "Refresh explicitly reviewed dependency proof").draft;
        const std::vector<Operation> forbidden_proof{MetadataOperation{MetadataKind::Evidence, "switch-proof", EditMode::Update,
            {{"detail", repaired.detail}}}};
        refuses([&] { service.preview_switch_storage(draft.handle, draft.generation, "function",
            testing::lifecycle_switch_detail(image), forbidden_proof); }, ServiceErrorCode::InvalidRequest);
        const auto changed = service.begin_draft(opened.snapshot.handle);
        const std::vector<Operation> note{MetadataOperation{MetadataKind::Evidence, "unrelated", EditMode::Add,
            {{"kind", "description"}, {"entity", ""}, {"source", "proof-source"}, {"record", "1"}, {"detail", "Saved unrelated note"}}}};
        const auto changed_info = service.apply(changed.handle, changed.generation, note, "Unrelated descriptive drift").draft;
        require(service.commit(opened.handle, request(changed_info, "v2-other-description")).status == OperationStatus::Committed,
            "Could not create unrelated saved-base drift");
        refuses([&] { service.commit(opened.handle, request(draft, "v2-full-base-conflict")); }, ServiceErrorCode::Conflict);
        same_draft(draft, service.draft_info(draft.handle));
        cancelled = false;
        try { (void)service.rebase(draft.handle, draft.generation, &control); }
        catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled, "Rebase ignored task cancellation");
        same_draft(draft, service.draft_info(draft.handle));
        draft = service.rebase(draft.handle, draft.generation).draft;
        const auto publish = request(draft, "v2-unique-publication");
        const auto outcome = service.commit(opened.handle, publish);
        require(outcome.status == OperationStatus::Committed, "Canonical v2 replay did not commit");
        committed_digest = outcome.after_digest;
        const auto duplicate = service.commit(opened.handle, publish);
        require(duplicate.after_digest == committed_digest
            && service.operation_status(opened.handle, publish.operation_id).status == OperationStatus::Committed,
            "Publication replay or status lost unique operation identity");
    }
    {
        MappingService service(roots);
        const auto opened = service.open_project(root); // descriptive-only edits remain image optional
        require(opened.snapshot.digest == committed_digest, "Restart lost v2 canonical persistence");
        auto draft = service.begin_draft(opened.snapshot.handle);
        TypePatch unrelated_type; unrelated_type.name = "Unrelated opaque descriptive type";
        const std::vector<Operation> note{MetadataOperation{MetadataKind::Evidence, "unrelated", EditMode::Update,
            {{"detail", "Descriptive edit without an image"}}},
            TypeOperation{"unrelated-type", EditMode::Add, unrelated_type}};
        draft = service.apply(draft.handle, draft.generation, note, "Image-optional description").draft;
        require(service.commit(opened.handle, request(draft, "v2-image-optional-note")).status == OperationStatus::Committed,
            "Descriptive-only replay incorrectly required an image");
        require(service.operation_status(opened.handle, "v2-unique-publication").status == OperationStatus::Committed,
            "Restart lost durable v2 operation status");
    }
}

void proof_reuse_uncached_boundaries()
{
    TemporaryDirectory directory;
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    auto p = testing::lifecycle_switch_project(image);
    const auto canonical = prepare_function_switch_storage_v2(p, image, "function", testing::lifecycle_switch_detail(image));
    p.schema_version = 3; p.required_features["function-owned-switch-storage"] = 2;
    p.extra_tables.push_back({"evidence/switch.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"switch-proof", "function-owned-switch-storage-v2", "function", "proof-source", "1", canonical}}});
    const auto root = directory.path / "valid"; save_project_new(p, root);
    const auto snapshot = load_project_snapshot(root);
    detail::SwitchProofBudget budget;
    detail::ScopedSwitchProofBudget scope(budget);
    detail::enable_switch_proof_reuse(budget, image);
    (void)function_switch_storage(snapshot.project(), &image);
    const auto key = detail::switch_proof_input_key(snapshot.project(), budget);
    for (unsigned mutation = 0; mutation < 3; ++mutation) {
        auto changed = snapshot.project();
        if (mutation == 0) changed.root = directory.path / "foreign";
        else if (mutation == 1) {
            auto files = changed.files.materialize();
            files["evidence/unparsed.csv"] = "unexpected header\n";
            changed.files = files;
        }
        else changed.digest = std::string(64, '0');
        require(detail::switch_proof_input_key(changed, budget) == key, "Bookkeeping was included in proof projection");
        const auto hits = budget.reuse_hits;
        (void)function_switch_storage(changed, &image);
        require(budget.reuse_hits == hits + 1, "Identical materialized proof did not reuse");
        bool refused = false;
        try { (void)prepare_project_changes(snapshot, changed, "Bookkeeping must still reject"); }
        catch (const ValidationError&) { refused = true; }
        require(refused, "Proof reuse bypassed grouped snapshot bookkeeping");
        ProjectEditor editor(snapshot, false); refused = false;
        try { editor.apply("Editor bookkeeping must still reject", [&](Project& value) {
            value.root = changed.root; value.files = changed.files; value.digest = changed.digest;
        }); } catch (const ValidationError&) { refused = true; }
        require(refused, "Proof reuse bypassed editor bookkeeping");
    }
    auto locations = snapshot.project(); locations.references[0].file = "relocs/diagnostic-only.csv"; locations.references[0].line = 987;
    require(detail::switch_proof_input_key(locations, budget) == key, "Reference location was not transport-only");
    require(prepare_project_changes(snapshot, locations, "Transport roundtrip").after_digest() == snapshot.project().digest,
        "Reference diagnostic location changed semantic serialization");
    const auto malformed = directory.path / "malformed"; save_project_new(p, malformed);
    write(malformed / "evidence" / "bad.csv", "id,kind,entity,source,record,detail,unknown\n");
    bool refused = false;
    try { (void)load_project_snapshot(malformed); } catch (const ValidationError&) { refused = true; }
    require(refused, "Proof reuse bypassed eager auxiliary parser/header checks");
    const auto roundtrip_root = directory.path / "roundtrip"; save_project_new(locations, roundtrip_root);
    const auto roundtrip = load_project_snapshot(roundtrip_root);
    const auto equal = detail::switch_proof_input_key(roundtrip.project(), budget) == key;
    const auto hits = budget.reuse_hits, misses = budget.reuse_misses;
    (void)function_switch_storage(roundtrip.project(), &image);
    require(equal ? budget.reuse_hits == hits + 1 : budget.reuse_misses == misses + 1,
        "Serialization roundtrip was assumed equivalent instead of keyed exactly");
    auto changed = roundtrip.project();
    const auto evidence = std::ranges::find_if(changed.extra_tables, [](const auto& table) {
        return metadata_kind(table.path) == MetadataKind::Evidence;
    });
    require(evidence != changed.extra_tables.end(), "Missing boundary fixture Evidence table");
    evidence->rows.push_back({"unrelated", "description", "", "proof-source", "1", "Materialized change with old bookkeeping digest"});
    require(changed.digest == roundtrip.project().digest && detail::switch_proof_input_key(changed, budget) != key,
        "Old snapshot digest concealed materialized auxiliary mutation");
    const auto before_miss = budget.reuse_misses;
    (void)function_switch_storage(changed, &image);
    require(budget.reuse_misses == before_miss + 1, "Changed auxiliary state hit old proof");
    std::cout << "proof reuse uncached parser/bookkeeping/roundtrip boundaries passed\n";
}


void ordinary_mixed_reproof_transaction(bool full_scale = false)
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    if (full_scale) { testing::SyntheticPe shape; testing::put32(bytes, shape.optional + 56, 0x40000); }
    std::copy_n(bytes.begin() + 0x200, 44, bytes.begin() + 0x240);
    testing::put32(bytes, 0x24c, 0x401064); testing::put32(bytes, 0x264, 0x401050); testing::put32(bytes, 0x268, 0x401056);
    testing::put32(bytes, 0x211, 0x402180); testing::put32(bytes, 0x251, 0x402180);
    testing::put32(bytes, 0x390, 0x402180); // Independently reviewed real pointer, outside the ordinary-view footprint.
    for (unsigned i = 0; i < 3; ++i) {
        bytes[0x300 + i * 5] = std::byte{0xb8}; testing::put32(bytes, 0x301 + i * 5, 0x402110 + i * 4);
    }
    bytes[0x30f] = std::byte{0xc3};
    const auto image = parse_pe(bytes);
    auto p = testing::lifecycle_switch_project(image);
    p.schema_version = 3; p.required_features = {{"function-owned-switch-storage", 2}, {"ordinary-data-view", 1}};
    p.sections.push_back({"data", ".rdata", Rva{0x2000}, 0x2400});
    auto duplicate = p.contributions[0]; duplicate.id = "allocation1"; duplicate.rva.value += 0x40; p.contributions.push_back(duplicate);
    const auto original_symbols = p.symbols; const auto original_refs = p.references;
    for (auto symbol : original_symbols) {
        symbol.id += "1"; symbol.name += "1"; symbol.contribution_id += "1"; symbol.rva->value += 0x40; p.symbols.push_back(symbol);
    }
    for (auto ref : original_refs) {
        ref.id += "1"; ref.contribution_id += "1"; ref.source.value += 0x40; ref.target_id += "1";
        ref.observed_target->value += 0x40; p.references.push_back(ref);
    }
    p.contributions.push_back({"caller", "module", "text", Rva{0x1100}, 16, SectionKind::Code, 1});
    p.contributions.push_back({"owner-storage", "module", "data", Rva{0x2100}, 32, SectionKind::ReadOnlyData, 4});
    p.contributions.push_back({"literal-storage", "module", "data", Rva{0x2160}, 64, SectionKind::ReadOnlyData, 4});
    p.contributions.push_back({"unrelated-pointer", "module", "text", Rva{0x1190}, 4, SectionKind::ReadOnlyData, 4});
    p.references.push_back({"unrelated-decision", "unrelated-pointer", Rva{0x1190}, RelocationKind::Dir32,
        "literal", 0, Rva{0x2180}, ReferenceState::Rejected});
    p.symbols.push_back({"owner", "_images", {}, "owner-storage", Rva{0x2100}, SymbolBinding::External, SymbolKind::Data, 16});
    p.symbols.push_back({"view", "_imageptr", {}, "owner-storage", Rva{0x2104}, SymbolBinding::External, SymbolKind::Data, 4});
    p.symbols.push_back({"literal", "_literal", {}, "literal-storage", Rva{0x2180}, SymbolBinding::External, SymbolKind::Data, 4});
    for (unsigned i = 0; i < 3; ++i) {
        const auto suffix = std::to_string(i);
        p.symbols.push_back({"flag" + suffix, "_flag" + suffix, {}, "owner-storage", Rva{0x2110 + i * 4},
            SymbolBinding::External, SymbolKind::Data, 4});
        p.references.push_back({"biased" + suffix, "caller", Rva{0x1101 + i * 5}, RelocationKind::Dir32,
            "view", static_cast<std::int32_t>(12 + i * 4), Rva{0x2110 + i * 4}, ReferenceState::Accepted});
    }
    for (unsigned i = 0; i < 2; ++i) p.references.push_back({"literal-ref" + std::to_string(i), "allocation" + (i ? std::string("1") : ""),
        Rva{0x1011 + i * 0x40}, RelocationKind::Dir32, "literal", 0, Rva{0x2180}, ReferenceState::Accepted});
    if (full_scale) {
        for (std::size_t i = p.symbols.size(); i < 4796; ++i)
            p.symbols.push_back({"scale-symbol-" + std::to_string(i), "unrelated", {}, {}, {}, SymbolBinding::Local, SymbolKind::Data, {}});
        for (std::size_t i = p.references.size(); i < 37705; ++i)
            p.references.push_back({"scale-reference-" + std::to_string(i), {}, Rva{0x4000 + static_cast<std::uint32_t>(i) * 4},
                RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected});
        CsvDocument notes{"evidence/scale.csv", metadata_schema(MetadataKind::Evidence).header, {}};
        for (std::size_t i = 0; i < 50278; ++i)
            notes.rows.push_back({"scale-evidence-" + std::to_string(i), "analysis", "scale-symbol-4795", "proof-source", "1", "unrelated"});
        p.extra_tables.push_back(std::move(notes));
        CsvDocument aliases{"aliases/scale.csv", metadata_schema(MetadataKind::Alias).header, {}};
        for (std::size_t i = 0; i < 6747; ++i)
            aliases.rows.push_back({"scale-alias-" + std::to_string(i), "scale-symbol-4795", "unrelated", "proof-source", "1"});
        p.extra_tables.push_back(std::move(aliases));
    }
    Json ordinary = {{"contract", "ordinary-data-view-v1"}, {"version", 1}, {"image_sha256", image.sha256()},
        {"provenance", {{"source", "proof-source"}, {"record", "1"}}},
        {"owner", {{"symbol", "owner"}, {"contribution", "owner-storage"}, {"rva", "8448"}, {"logical_size", "16"}}},
        {"views", Json::array({{{"symbol", "view"}, {"byte_offset", "4"}, {"extent", "4"}}})}, {"dependency_digest", ""}};
    std::vector<SwitchStorageReproofSelection> roots;
    CsvDocument proofs{"evidence/combined.csv", metadata_schema(MetadataKind::Evidence).header, {}};
    for (unsigned i = 0; i < 2; ++i) {
        auto relation = Json::parse(testing::lifecycle_switch_detail(image));
        const auto suffix = i ? std::string("1") : "";
        relation["owner_rva"] = std::to_string(0x1000 + i * 0x40); relation["storage_end"] = std::to_string(0x102c + i * 0x40);
        relation["code"][0]["rva"] = std::to_string(0x1000 + i * 0x40);
        relation["tables"][0]["rva"] = std::to_string(0x1024 + i * 0x40); relation["tables"][0]["symbol"] = "table" + suffix;
        relation["tables"][0]["dispatches"] = Json::array({"dispatch" + suffix});
        roots.push_back({"function" + suffix, "switch-proof" + suffix, relation.dump()});
        proofs.rows.push_back({roots.back().evidence_id, "function-owned-switch-storage-v2", roots.back().owner_id, "proof-source", "1",
            prepare_function_switch_storage_v2(p, image, roots.back().owner_id, roots.back().detail)});
    }
    roots.push_back({"owner", "ordinary-proof", ordinary.dump()});
    proofs.rows.push_back({"ordinary-proof", "ordinary-data-view-v1", "owner", "proof-source", "1",
        detail::prepare_ordinary_data_view_v1(p, image, "owner", ordinary.dump())});
    p.extra_tables.push_back(proofs);
    require(function_switch_storage(p, &image).size() == 2, "Combined fixture initial proof failed");
    const auto path = directory.path / "combined", executable = directory.path / "original.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}); save_project_new(p, path);
    MappingService service({{directory.path}, {directory.path}, {directory.path}, {}, {directory.path}});
    const auto opened = service.open_project(path, executable); const auto view = service.open_view(opened.snapshot.handle);
    auto draft = service.begin_draft(opened.snapshot.handle); const auto original = draft;
    if (!full_scale) {
        const auto list = directory.path / "protected-names.csv";
        write(list, "0x402100,renamed_owner\n0x402104,renamed_view\n0x402110,invalid\xef\xbb\xbf" "suffix\n");
        const auto reviewed = service.preview_names_list(draft.handle, draft.generation, list);
        require(reviewed.rows.entries.size() == 3 && reviewed.selected_replacements.empty(), "Protected rows were not visible for review");
        for (const auto& row : reviewed.rows.entries) {
            const auto reason = row.line == 3 ? "cannot be stored" : "verified data view";
            require(!row.replacement_available && row.reason.find(reason) != std::string::npos, "Replacement review offered a known rejected name");
            const std::array selected{row.line};
            refuses([&] { (void)service.preview_names_list(draft.handle, draft.generation, list,
                NamesListRows::Changes, {}, nullptr, selected); }, ServiceErrorCode::InvalidRequest);
            refuses([&] { (void)service.apply_names_list(draft.handle, draft.generation, list,
                reviewed.digest, "Refuse protected replacement", false, nullptr, selected); }, ServiceErrorCode::Conflict);
        }
        require(service.draft_info(draft.handle).generation == original.generation, "Refused replacements edited the protected mapping");
    }
    std::vector<Operation> prerequisites{SplitOperation{{"literal-storage", Rva{0x2180}, "literal-tail", {}}, false}};
    for (unsigned i = 0; i < 3; ++i) prerequisites.emplace_back(RebindOperation{"biased" + std::to_string(i), "flag" + std::to_string(i)});
    std::size_t peak_staging = 0, peak_retained = 0;
    std::vector<std::tuple<std::string, std::size_t, std::size_t>> ledger;
    const auto ready = [&] {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            peak_staging = std::max(peak_staging, phase.staging); peak_retained = std::max(peak_retained, phase.retained);
            ledger.emplace_back(std::string(phase.phase), phase.staging, phase.retained);
        });
        return service.preview_switch_storage_reproof(view, roots, prerequisites);
    }();
    {
        const auto at = [&](std::string_view name) {
            const auto found = std::ranges::find_if(ledger, [&](const auto& row) { return std::get<0>(row) == name; });
            require(found != ledger.end(), "Reproof ledger has no phase " + std::string(name));
            return found;
        };
        // What the guard and the BEFORE proof staged died with them, so the replay does not pay for it too.
        require(std::get<1>(*at("input.guard.end")) == std::get<1>(*at("input.guard.begin")), "Input guard kept its staging charge");
        require(std::get<1>(*at("before.image.end")) == std::get<1>(*at("before.image.begin")), "BEFORE proof kept its staging charge");
        // The image proof replaces the structural proof, so only one of them stays charged.
        const auto structural = at("v2.structural.complete"), upgraded = at("v2.image.complete");
        const auto retain_before = [&](auto end) {
            for (auto row = end; row != ledger.begin();)
                if (std::get<0>(*--row) == "reuse.retain.begin") return row;
            throw std::runtime_error("Reproof ledger retained no proof");
        };
        const auto first = std::get<2>(*structural) - std::get<2>(*retain_before(structural));
        const auto before_second = std::get<2>(*retain_before(upgraded));
        require(first > 0 && std::get<2>(*upgraded) < before_second + first, "Upgraded proof kept the charge of the proof it replaced");
    }
    if (full_scale) std::cout << "Full-scale ordinary reproof: symbols=4796 refs=37705 evidence=50281 aliases=6747 peak_staging="
        << peak_staging << " peak_retained=" << peak_retained << '\n';
    require(ready.ready && ready.updates.size() == 3 && ready.affected_evidence_ids.size() == 3,
        "Combined three-root reproof failed: " + rpc::encode(ready).dump());
    require(service.draft_info(draft.handle).generation == original.generation, "Preview changed draft generation");
    const auto copied_path = directory.path / "immutable-copy";
    fs::copy(path, copied_path, fs::copy_options::recursive);
    const auto copied = service.open_project(copied_path, executable);
    require(copied.snapshot.digest == opened.snapshot.digest, "Project root path changed captured digest");
    const auto copied_view = service.open_view(copied.snapshot.handle);
    const auto copied_ready = service.preview_switch_storage_reproof(copied_view, roots, prerequisites);
    require(copied_ready.ready && copied_ready.input_digest == ready.input_digest && copied_ready.candidate_digest == ready.candidate_digest
        && copied_ready.updates.size() == ready.updates.size(), "Copy-path reproof changed canonical updates");
    for (std::size_t i = 0; i < ready.updates.size(); ++i)
        require(copied_ready.updates[i].detail == ready.updates[i].detail
            && copied_ready.updates[i].evidence_id == ready.updates[i].evidence_id
            && copied_ready.updates[i].owner_id == ready.updates[i].owner_id, "Copy-path root identity/detail differs");
    const auto refuse = [&](const auto& selected) {
        const auto result = service.preview_switch_storage_reproof(view, selected, prerequisites);
        require(!result.ready && result.updates.empty() && result.affected_evidence_ids.empty() && result.candidate_digest.empty(),
            "Combined refusal exposed partial proof");
    };
    for (unsigned i = 0; i < roots.size(); ++i) { auto missing = roots; missing.erase(missing.begin() + i); refuse(missing); }
    auto mutated = roots; auto changed = ordinary; changed["views"][0]["extent"] = "3"; mutated.back().detail = changed.dump(); refuse(mutated);
    auto changed_decision = prerequisites;
    RelocationPatch decision; decision.state = ReferenceState::Rejected;
    changed_decision.emplace_back(RelocationOperation{"biased0", EditMode::Update, decision});
    const auto decision_refusal = service.preview_switch_storage_reproof(view, roots, changed_decision);
    require(!decision_refusal.ready && decision_refusal.updates.empty(), "Reproof changed a retained reference decision");
    if (!full_scale) {
        auto reviewed_decision = prerequisites; RelocationPatch accepted_pointer; accepted_pointer.state = ReferenceState::Accepted;
        reviewed_decision.emplace_back(RelocationOperation{"unrelated-decision", EditMode::Update, accepted_pointer});
        const auto reviewed = service.preview_switch_storage_reproof(view, roots, reviewed_decision);
        require(reviewed.ready && reviewed.updates.size() == 3,
            "Explicit unrelated real-pointer decision was incorrectly treated as an ordinary-view dependency: " + rpc::encode(reviewed).dump());
        auto invalid_post = prerequisites; RelocationPatch wrong_field; wrong_field.addend = 17;
        invalid_post.emplace_back(RelocationOperation{"entry0", EditMode::Update, wrong_field});
        const auto invalid = service.preview_switch_storage_reproof(view, roots, invalid_post);
        require(!invalid.ready && invalid.updates.empty(), "Image-first POST validation accepted wrong original field arithmetic");
        auto changed_key = prerequisites; SymbolPatch changed_name; changed_name.name = "changed_literal_identity";
        changed_key.emplace_back(SymbolOperation{"literal", EditMode::Update, changed_name});
        const auto revised = service.preview_switch_storage_reproof(view, roots, changed_key);
        require(revised.ready && revised.candidate_digest != ready.candidate_digest, "Changed POST key reused stale canonical outcome");
        auto stale_updates = changed_key;
        for (const auto& root : ready.updates) stale_updates.emplace_back(MetadataOperation{MetadataKind::Evidence,
            root.evidence_id, EditMode::Update, {{"detail", root.detail}}});
        bool stale_post_refused = false;
        try { (void)service.apply(draft.handle, draft.generation, stale_updates, "Reject stale updated POST key"); }
        catch (const ValidationError&) { stale_post_refused = true; }
        require(stale_post_refused && service.draft_info(draft.handle).generation == original.generation,
            "Stale canonical updates changed draft or crossed the POST key boundary");
    }
    auto adoption = prerequisites;
    for (const auto& root : ready.updates) {
        const auto prior = std::ranges::find(proofs.rows, root.evidence_id, [](const auto& row) { return row[0]; });
        auto before = Json::parse((*prior)[5]), after = Json::parse(root.detail);
        before.erase("dependency_digest"); after.erase("dependency_digest"); require(before == after, "Reproof changed descriptor claims");
        adoption.emplace_back(MetadataOperation{MetadataKind::Evidence, root.evidence_id, EditMode::Update, {{"detail", root.detail}}});
    }
    draft = service.apply(draft.handle, draft.generation, adoption, "Atomic combined reproof").draft;
    require(service.preview(draft.handle, draft.generation, "Combined digest").changes.after_digest() == ready.candidate_digest,
        "Combined candidate differs from ordinary adoption");
    { auto read = service.read(draft.handle, draft.generation);
      require(detail::ordinary_data_views(read.project(), &image).size() == 1 && function_switch_storage(read.project(), &image).size() == 2,
          "Combined adopted proof did not replay");
      for (unsigned i = 0; i < 3; ++i) {
          const auto& r = record(read.project().references, "biased" + std::to_string(i));
          require(r.target_id == "flag" + std::to_string(i) && r.addend == 0 && r.state == ReferenceState::Accepted
              && r.observed_target == Rva{0x2110 + i * 4}, "Reproof changed observations/reference decisions");
      }
      for (const auto& table : read.project().extra_tables) if (table.path.starts_with("evidence/")) for (const auto& row : table.rows)
          for (const auto& old : proofs.rows) if (old[0] == row[0])
              require(std::equal(row.begin(), row.begin() + 5, old.begin()), "Reproof changed retained identity/provenance"); }
    draft = service.undo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Combined undo").changes.after_digest() == opened.snapshot.digest, "Combined undo not atomic");
    draft = service.redo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Combined redo").changes.after_digest() == ready.candidate_digest, "Combined redo differs");
    refuses([&] { service.preview_switch_storage_reproof(draft.handle, original.generation, roots, prerequisites); }, ServiceErrorCode::StaleGeneration);
    auto stale = p; stale.symbols[4].name = "renamed_images";
    bool stale_refused = false;
    try { (void)detail::capture_ordinary_data_view_reproof_before(stale, image); }
    catch (const ValidationError&) { stale_refused = true; }
    require(stale_refused, "Stale BEFORE seal was silently refreshed");
    const auto captured = detail::capture_ordinary_data_view_reproof_before(p, image);
    auto equal_copy = p; detail::SwitchProofBudget different_budget;
    const std::vector<detail::SwitchReproofRoot> ordinary_roots{{"owner", "ordinary-proof", ordinary.dump()}};
    bool foreign_refused = false;
    try { (void)detail::reprove_ordinary_data_views(equal_copy, equal_copy, image, *captured, ordinary_roots, different_budget); }
    catch (const ValidationError&) { foreign_refused = true; }
    require(foreign_refused, "Completed BEFORE capture crossed its immutable input boundary");
    std::cout << "combined reproof: two switches + ordinary; three out-of-range target rebinds; closure/descriptor/stale/atomicity passed\n";
}

void mixed_switch_reproof_transaction()
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    for (unsigned i = 0; i < 4; ++i) {
        const auto delta = i * 0x40;
        if (i) std::copy_n(bytes.begin() + 0x200, 44, bytes.begin() + 0x200 + delta);
        testing::put32(bytes, 0x20c + delta, 0x401024 + delta);
        testing::put32(bytes, 0x224 + delta, 0x401010 + delta);
        testing::put32(bytes, 0x228 + delta, 0x401016 + delta);
        testing::put32(bytes, 0x211 + delta, 0x401180);
    }
    const auto image = parse_pe(bytes);
    auto p = testing::lifecycle_switch_project(image);
    p.extra_tables[0].rows[0][3] = "4";
    p.schema_version = 3;
    p.required_features = {{"function-owned-switch-storage", 2}, {"function-owned-comparison-storage", 1}};
    const auto base_symbols = p.symbols; const auto base_refs = p.references;
    std::vector<SwitchStorageReproofSelection> roots;
    CsvDocument proofs{"evidence/mixed.csv", metadata_schema(MetadataKind::Evidence).header, {}};
    for (unsigned i = 0; i < 4; ++i) {
        const auto suffix = i ? std::to_string(i) : std::string{};
        const auto delta = i * 0x40;
        if (i) {
            p.contributions.push_back({"allocation" + suffix, "module", "text", Rva{0x1000 + delta}, 44, SectionKind::Code, 1});
            for (auto s : base_symbols) { s.id += suffix; s.name += suffix; s.contribution_id += suffix;
                s.rva->value += delta; p.symbols.push_back(std::move(s)); }
            for (auto r : base_refs) { r.id += suffix; r.contribution_id += suffix; r.source.value += delta;
                r.target_id += suffix; r.observed_target->value += delta; p.references.push_back(std::move(r)); }
        }
        p.references.push_back({"mixed-literal-ref" + suffix, "allocation" + suffix, Rva{0x1011 + delta},
            RelocationKind::Dir32, "mixed-literal", 0, Rva{0x1180}, ReferenceState::Accepted});
        auto detail = Json::parse(testing::lifecycle_switch_detail(image));
        detail["owner_rva"] = std::to_string(0x1000 + delta); detail["storage_end"] = std::to_string(0x102c + delta);
        detail["code"][0]["rva"] = std::to_string(0x1000 + delta);
        detail["tables"][0]["rva"] = std::to_string(0x1024 + delta);
        detail["tables"][0]["symbol"] = "table" + suffix;
        detail["tables"][0]["dispatches"] = Json::array({"dispatch" + suffix});
        if (i >= 2) {
            detail["contract"] = "function-owned-comparison-storage-v1"; detail["version"] = 1;
            detail["uncertainties"] = {{"index_domains", "unproved"}, {"indirect_calls", Json::array()}};
        }
        roots.push_back({"function" + suffix, "mixed-proof-" + std::to_string(i), detail.dump()});
    }
    p.contributions.push_back({"mixed-literal-storage", "module", "text", Rva{0x1160}, 64, SectionKind::ReadOnlyData, 1});
    p.symbols.push_back({"mixed-literal", "shared_literal", {}, "mixed-literal-storage", Rva{0x1180},
        SymbolBinding::Local, SymbolKind::Data, 4});
    for (unsigned i = 0; i < roots.size(); ++i) {
        const auto& root = roots[i];
        const auto canonical = i < 2 ? prepare_function_switch_storage_v2(p, image, root.owner_id, root.detail)
            : prepare_function_comparison_storage_v1(p, image, root.owner_id, root.detail);
        proofs.rows.push_back({root.evidence_id, i < 2 ? "function-owned-switch-storage-v2" : "function-owned-comparison-storage-v1",
            root.owner_id, "proof-source", std::to_string(i + 1), canonical});
    }
    p.extra_tables.push_back(proofs);
    require(function_switch_storage(p, &image).size() == 4, "Mixed fixture failed initial full proof");
    const auto root_path = directory.path / "mixed", executable = directory.path / "synthetic.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}); save_project_new(p, root_path);
    MappingService service({{directory.path}, {directory.path}, {directory.path}});
    const auto opened = service.open_project(root_path, executable);
    const auto view = service.open_view(opened.snapshot.handle);
    auto draft = service.begin_draft(opened.snapshot.handle); const auto original = draft;
    const std::vector<Operation> split{SplitOperation{{"mixed-literal-storage", Rva{0x1180}, {}, {}}, false}};
    const auto legacy = service.preview_switch_storage(view, roots[0].owner_id, roots[0].detail, split);
    require(!legacy.ready, "Single-owner preview silently repaired mixed peers");
    std::size_t candidate_builds = 0, candidate_staging = 0, candidate_work = 0, build_steps = 0, allocation_staging = 0;
    std::size_t peak_staging = 0, peak_retained = 0, structural_misses = 0;
    const auto ready = [&] {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            peak_staging = std::max(peak_staging, phase.staging); peak_retained = std::max(peak_retained, phase.retained);
            structural_misses = std::max(structural_misses, phase.misses);
            if (phase.phase == "reference.candidates.allocate.begin") allocation_staging = phase.staging;
            if (phase.phase == "reference.candidates.build.begin") {
                require(phase.owner_steps == 0, "Mixed candidate startup moved into an owner proof scope");
                build_steps = phase.steps; candidate_staging += phase.staging - allocation_staging;
            }
            if (phase.phase == "reference.candidates.build.complete") {
                const auto work = phase.steps - build_steps;
                require(work == 65536 + p.symbols.size() + 4 * p.references.size(), "Mixed candidate construction visits were not fully charged");
                candidate_work += work; ++candidate_builds;
            }
        });
        return service.preview_switch_storage_reproof(draft.handle, draft.generation, roots, split);
    }();
    std::cout << "mixed reference indexes: builds=" << candidate_builds << " construction_steps=" << candidate_work
        << " candidate_staging=" << candidate_staging << " peak_staging=" << peak_staging << " peak_retained=" << peak_retained
        << " structural_misses=" << structural_misses << '\n';
    require(candidate_builds == 3 && structural_misses == 2,
        "One-split mixed lifecycle lost its two structural misses plus POST closure index");
    require(ready.ready && ready.updates.size() == 4 && ready.affected_evidence_ids.size() == 4
        && ready.prerequisite_effects.size() == 1 && ready.prerequisite_effects[0].created_ids.size() == 1,
        "Complete four-root mixed preview failed: " + rpc::encode(ready).dump());
    same_draft(original, service.draft_info(draft.handle));
    {
        // Append the middle interval after the higher interval. Canonical CSV
        // serialization must restore address order and miss the complete key.
        const std::vector<Operation> reordered_splits{
            SplitOperation{{"mixed-literal-storage", Rva{0x1180}, "synthetic-first-tail", {}}, false},
            SplitOperation{{"mixed-literal-storage", Rva{0x1170}, "synthetic-middle-tail", {}}, false},
            SplitOperation{{"synthetic-first-tail", Rva{0x1190}, "synthetic-last-tail", {}}, false}};
        std::size_t builds = 0, final_builds = 0, misses = 0, steps = 0, work = 0, charged = 0, before_allocate = 0;
        bool final_digest = false;
        const auto reordered = [&] {
            detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
                misses = std::max(misses, phase.misses);
                if (phase.phase == "final.digest.begin") final_digest = true;
                if (phase.phase == "reference.candidates.allocate.begin") before_allocate = phase.staging;
                if (phase.phase == "reference.candidates.build.begin") {
                    require(phase.owner_steps == 0, "Reparsed candidate build moved past its original startup reset");
                    steps = phase.steps; charged += phase.staging - before_allocate;
                    if (final_digest) ++final_builds;
                }
                if (phase.phase == "reference.candidates.build.complete") {
                    require(phase.steps - steps == 65536 + p.symbols.size() + 4 * p.references.size(),
                        "Reparsed candidate construction performed-work accounting differs");
                    work += phase.steps - steps; ++builds;
                }
            });
            return service.preview_switch_storage_reproof(draft.handle, draft.generation, roots, reordered_splits);
        }();
        require(reordered.ready && reordered.updates.size() == 4 && reordered.affected_evidence_ids.size() == 4
            && reordered.prerequisite_effects.size() == 3, "Three-split synthetic mixed final reparse did not finish");
        require(builds == 4 && final_builds == 1 && misses == 3,
            "Three-split synthetic serialization/order miss did not build its own final candidate index");
        require(charged * candidate_builds == candidate_staging * builds,
            "Same-reference candidate arrays changed capacity across final reparse");
        std::cout << "mixed reparsed reference indexes: builds=" << builds << " final_builds=" << final_builds
            << " structural_misses=" << misses << " construction_steps=" << work << " candidate_staging=" << charged << '\n';
        same_draft(original, service.draft_info(draft.handle));
    }
    const auto refuse = [&](const auto& selected, const auto& prerequisites) {
        const auto result = service.preview_switch_storage_reproof(draft.handle, draft.generation, selected, prerequisites);
        require(!result.ready && result.updates.empty() && result.prerequisite_effects.empty()
            && result.affected_evidence_ids.empty() && result.candidate_digest.empty(), "Mixed refusal leaked a partial seal");
        same_draft(original, service.draft_info(draft.handle));
    };
    for (unsigned omitted = 0; omitted < roots.size(); ++omitted) {
        auto missing = roots; missing.erase(missing.begin() + omitted); refuse(missing, split);
    }
    { auto wrong = roots; wrong[2].owner_id = roots[0].owner_id; refuse(wrong, split); }
    { auto wrong = roots; wrong[0].evidence_id = roots[2].evidence_id; refuse(wrong, split); }
    { auto duplicate = roots; duplicate.push_back(roots[2]); refuse(duplicate, split); }
    for (unsigned change = 0; change < 5; ++change) {
        auto wrong = roots; auto detail = Json::parse(wrong[2].detail);
        if (change == 0) detail["uncertainties"]["index_domains"] = "proved";
        if (change == 1) detail["uncertainties"]["indirect_calls"].push_back("0x1080");
        if (change == 2) { detail.erase("contract"); detail.erase("uncertainties"); detail["version"] = 2; }
        if (change == 3) detail["owner_size"] = "33";
        if (change == 4) detail["image_sha256"] = std::string(64, '0');
        wrong[2].detail = detail.dump(); refuse(wrong, split);
    }
    for (const auto mode : {EditMode::Remove, EditMode::Update}) {
        const std::vector<Operation> forbidden{MetadataOperation{MetadataKind::Evidence, roots[2].evidence_id, mode,
            mode == EditMode::Remove ? std::map<std::string, std::string>{} : std::map<std::string, std::string>{{"kind", "description"}}}};
        refuses([&] { service.preview_switch_storage_reproof(view, roots, forbidden); }, ServiceErrorCode::InvalidRequest);
    }
    std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
    bool stopped = false;
    try { service.preview_switch_storage_reproof(view, roots, split, &cancelled); } catch (const TaskCancelled&) { stopped = true; }
    require(stopped, "Mixed preview ignored cancellation");
    const auto tail = ready.prerequisite_effects[0].created_ids[0];
    auto adoption = split;
    adoption[0] = SplitOperation{{"mixed-literal-storage", Rva{0x1180}, tail, {}}, false};
    for (const auto& update : ready.updates) adoption.emplace_back(MetadataOperation{MetadataKind::Evidence,
        update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
    auto changed = adoption; SymbolPatch renamed; renamed.name = "changed_shared_literal";
    changed.insert(changed.begin() + 1, SymbolOperation{"mixed-literal", EditMode::Update, renamed});
    bool stale = false;
    try { service.apply(draft.handle, draft.generation, changed, "Changed mixed prerequisite"); } catch (const ValidationError&) { stale = true; }
    require(stale, "Changed prerequisite reused mixed canonical proofs"); same_draft(original, service.draft_info(draft.handle));
    std::size_t cold_candidate_builds = 0;
    draft = [&] {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            if (phase.phase == "reference.candidates.build.begin") ++cold_candidate_builds;
        });
        return service.apply(draft.handle, draft.generation, adoption, "Atomic four-root mixed adoption").draft;
    }();
    require(cold_candidate_builds == 0, "Ordinary mixed adoption inherited reusable candidate startup");
    require(service.preview(draft.handle, draft.generation, "Mixed equality").changes.after_digest() == ready.candidate_digest,
        "Mixed ordinary adoption differs from captured candidate");
    { auto read = service.read(draft.handle, draft.generation);
      require(function_switch_storage(read.project(), &image).size() == 4, "Mixed adoption omitted family image proof");
      for (const auto& table : read.project().extra_tables) if (table.path.starts_with("evidence/")) for (const auto& row : table.rows)
          for (const auto& before : proofs.rows) if (row[0] == before[0])
              require(std::equal(row.begin(), row.begin() + 5, before.begin()), "Mixed update changed existing Evidence identity/provenance"); }
    draft = service.undo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Mixed undo").changes.after_digest() == opened.snapshot.digest, "Mixed undo not atomic");
    draft = service.redo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Mixed redo").changes.after_digest() == ready.candidate_digest, "Mixed redo lost candidate");
    refuses([&] { service.preview_switch_storage_reproof(draft.handle, original.generation, roots, split); }, ServiceErrorCode::StaleGeneration);
    auto other = service.begin_draft(opened.snapshot.handle);
    const std::vector<Operation> note{MetadataOperation{MetadataKind::Evidence, "mixed-unrelated-note", EditMode::Add,
        {{"kind", "description"}, {"entity", ""}, {"source", "proof-source"}, {"record", "4"}, {"detail", "unrelated"}}}};
    other = service.apply(other.handle, other.generation, note, "Mixed private fixture drift").draft;
    require(service.commit(opened.handle, request(other, "mixed-private-rebase")).status == OperationStatus::Committed, "Mixed fixture drift failed");
    draft = service.rebase(draft.handle, draft.generation).draft;
    { auto read = service.read(draft.handle, draft.generation);
      require(function_switch_storage(read.project(), &image).size() == 4, "Mixed guarded rebase lost family image proof"); }
    service.discard(draft.handle, draft.generation);
    auto post = p; post.contributions.back().size = 32;
    post.contributions.push_back({"mixed-resource-tail", "module", "text", Rva{0x1180}, 32, SectionKind::ReadOnlyData, 1});
    post.symbols.back().contribution_id = "mixed-resource-tail";
    std::vector<detail::SwitchReproofRoot> native_roots;
    for (const auto& selected : roots) native_roots.push_back({selected.owner_id, selected.evidence_id, selected.detail});
    { auto wrong = p;
      for (auto& table : wrong.extra_tables) for (auto& row : table.rows) if (row[0] == roots[3].evidence_id)
          row[1] = "function-owned-switch-storage-v2";
      detail::SwitchProofBudget budget; bool rejected = false;
      try { detail::reprove_switch_storage_v2(wrong, wrong, image, native_roots, budget); } catch (const ValidationError&) { rejected = true; }
      require(rejected, "Mixed root accepted mismatched persisted Evidence family"); }
    { auto stale_before = p;
      for (auto& table : stale_before.extra_tables) for (auto& row : table.rows) if (row[0] == roots[3].evidence_id) {
          auto detail = Json::parse(row[5]); detail["dependency_digest"] = std::string(64, '0'); row[5] = detail.dump(); }
      bool rejected = false; try { function_switch_storage(stale_before, &image); } catch (const ValidationError&) { rejected = true; }
      require(rejected, "Global before validation accepted stale unrelated comparison"); }
    { auto unrelated_post = p;
      for (auto& symbol : unrelated_post.symbols) if (symbol.id == roots[3].owner_id) symbol.name += "changed";
      detail::SwitchProofBudget budget; bool rejected = false;
      try { detail::reprove_switch_storage_v2(p, unrelated_post, image, std::span(native_roots).first(3), budget); }
      catch (const ValidationError&) { rejected = true; }
      require(rejected, "Unselected comparison dependency change escaped closure"); }
    { detail::SwitchProofBudget budget;
      const auto unchanged = detail::reprove_switch_storage_v2(p, p, image, std::span(native_roots).first(3), budget);
      require(unchanged.updates.size() == 3 && unchanged.affected_evidence_ids.empty(), "Unchanged unselected comparison must remain valid"); }
    { auto wrong_bytes = bytes; wrong_bytes.back() ^= std::byte{1}; const auto wrong_image = parse_pe(wrong_bytes);
      detail::SwitchProofBudget budget; bool rejected = false;
      try { detail::reprove_switch_storage_v2(p, post, wrong_image, native_roots, budget); } catch (const ValidationError&) { rejected = true; }
      require(rejected, "Mixed semantic proof accepted wrong original image"); }
    { std::stop_source during; NativeTaskControl control{during.get_token()}; detail::SwitchProofBudget budget; budget.control = &control;
      bool reached = false; detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
          if (phase.phase == "reproof.closure.complete") { reached = true; during.request_stop(); } });
      bool rejected = false; try { detail::reprove_switch_storage_v2(p, post, image, native_roots, budget); } catch (const TaskCancelled&) { rejected = true; }
      require(reached && rejected, "Mixed selected image phase ignored mid-invocation cancellation"); }
    for (unsigned bound = 0; bound < 3; ++bound) {
        detail::SwitchProofBudget budget;
        // Staging and steps are allowed more on a bigger model, so these are set past anything this one adds.
        if (bound == 0) budget.staging = std::size_t{1} << 40;
        if (bound == 1) budget.retained = 64u * 1024 * 1024;
        if (bound == 2) budget.steps = std::size_t{1} << 40;
        bool limited = false;
        try { detail::reprove_switch_storage_v2(p, post, image, native_roots, budget); } catch (const detail::SwitchProofLimit&) { limited = true; }
        require(limited, "Mixed roots bypassed existing aggregate resource ceiling");
    }
    std::vector<SwitchStorageReproofSelection> excess(65, roots[0]);
    refuses([&] { service.preview_switch_storage_reproof(view, excess, {}); }, ServiceErrorCode::LimitExceeded);
    const std::vector<Operation> too_many(1021, split[0]);
    refuses([&] { service.preview_switch_storage_reproof(view, roots, too_many); }, ServiceErrorCode::LimitExceeded);
    std::cout << "mixed reproof: two strict + two comparison roots; omissions/family/uncertainty/image/prerequisite/resource/cancel/adoption/equality/undo/redo passed\n";
}

// A draft spends its replay on what it changes. An unchanged relation the image
// never proved does not refuse the unrelated adoption; a check of the draft does.
void switch_v2_adoption_keeps_unchanged_relations()
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    std::copy_n(bytes.begin() + 0x200, 44, bytes.begin() + 0x280);
    testing::put32(bytes, 0x28c, 0x4010a4);
    testing::put32(bytes, 0x2a4, 0x401090); testing::put32(bytes, 0x2a8, 0x401096);
    bytes[0x2a2] = std::byte{0xcc}; // Not padding: the second owner's proof cannot replay.
    const auto image = parse_pe(bytes);
    auto p = testing::lifecycle_switch_project(image);
    p.contributions.push_back({"allocation2", "module", "text", Rva{0x1080}, 44, SectionKind::Code, 1});
    const auto symbols = p.symbols; const auto refs = p.references;
    for (auto s : symbols) { s.id += "2"; s.name += "2"; s.contribution_id += "2"; s.rva->value += 0x80; p.symbols.push_back(s); }
    for (auto r : refs) { r.id += "2"; r.contribution_id += "2"; r.source.value += 0x80; r.target_id += "2";
        r.observed_target->value += 0x80; p.references.push_back(r); }
    p.schema_version = 3; p.required_features["function-owned-switch-storage"] = 2;
    auto second = Json::parse(testing::lifecycle_switch_detail(image));
    second["owner_rva"] = "0x1080"; second["storage_end"] = "0x10ac"; second["code"][0]["rva"] = "0x1080";
    second["tables"][0]["rva"] = "0x10a4"; second["tables"][0]["symbol"] = "table2";
    second["tables"][0]["dispatches"] = Json::array({"dispatch2"});
    {
        detail::SwitchProofBudget budget;
        second["dependency_digest"] = detail::switch_dependency_probe(p, "function2", second.dump(), budget, false).digest;
    }
    p.extra_tables.push_back({"evidence/switch.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"switch-proof2", "function-owned-switch-storage-v2", "function2", "proof-source", "1", second.dump()}}});
    const auto canonical = prepare_function_switch_storage_v2(p, image, "function", testing::lifecycle_switch_detail(image));
    const auto root = directory.path / "kept", executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}); save_project_new(p, root);
    MappingService service({{directory.path}, {directory.path}, {directory.path}});
    const auto opened = service.open_project(root, executable);
    auto draft = service.begin_draft(opened.snapshot.handle);
    draft = service.apply(draft.handle, draft.generation, testing::lifecycle_switch_adoption(canonical), "Adopt beside a kept relation").draft;
    const auto storage_error = [](const std::vector<Diagnostic>& found) {
        return std::ranges::any_of(found, [](const Diagnostic& d) {
            return d.code == "function-owned-switch-storage" && d.message.find("exact padding within the limit") != std::string::npos; });
    };
    // A plain check reuses the kept relation, whose digest still matches; a full check proves it again.
    require(!storage_error(service.check(draft.handle, draft.generation, {})), "Plain check of the draft proved the kept relation again");
    {
        const FullStorageReproof full;
        require(storage_error(service.check(draft.handle, draft.generation, {})), "Check of the draft did not replay the relation adoption kept");
    }
}

// Each apply replays its own group. Commit replays the groups and then rechecks the
// whole draft against its saved base, so that pass replays what every group adopted.
void switch_v2_final_recheck_spans_draft_groups()
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    std::copy_n(bytes.begin() + 0x200, 44, bytes.begin() + 0x280);
    testing::put32(bytes, 0x28c, 0x4010a4);
    testing::put32(bytes, 0x2a4, 0x401090); testing::put32(bytes, 0x2a8, 0x401096);
    const auto image = parse_pe(bytes);
    auto p = testing::lifecycle_switch_project(image);
    p.contributions.push_back({"allocation2", "module", "text", Rva{0x1080}, 44, SectionKind::Code, 1});
    const auto symbols = p.symbols; const auto refs = p.references;
    for (auto s : symbols) { s.id += "2"; s.name += "2"; s.contribution_id += "2"; s.rva->value += 0x80; p.symbols.push_back(s); }
    for (auto r : refs) { r.id += "2"; r.contribution_id += "2"; r.source.value += 0x80; r.target_id += "2";
        r.observed_target->value += 0x80; p.references.push_back(r); }
    p.schema_version = 3; p.required_features["function-owned-switch-storage"] = 2;
    auto second = Json::parse(testing::lifecycle_switch_detail(image));
    second["owner_rva"] = "0x1080"; second["storage_end"] = "0x10ac"; second["code"][0]["rva"] = "0x1080";
    second["tables"][0]["rva"] = "0x10a4"; second["tables"][0]["symbol"] = "table2";
    second["tables"][0]["dispatches"] = Json::array({"dispatch2"});
    const auto first_proof = prepare_function_switch_storage_v2(p, image, "function", testing::lifecycle_switch_detail(image));
    const auto second_proof = prepare_function_switch_storage_v2(p, image, "function2", second.dump());
    const auto root = directory.path / "groups", executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}); save_project_new(p, root);
    MappingService service({{directory.path}, {directory.path}, {directory.path}});
    const auto opened = service.open_project(root, executable);
    auto draft = service.begin_draft(opened.snapshot.handle);
    draft = service.apply(draft.handle, draft.generation, testing::lifecycle_switch_adoption(first_proof), "First group").draft;
    const std::vector<Operation> adding{MetadataOperation{MetadataKind::Evidence, "switch-proof2", EditMode::Add,
        {{"kind", "function-owned-switch-storage-v2"}, {"entity", "function2"}, {"source", "proof-source"},
         {"record", "1"}, {"detail", second_proof}}}};
    std::vector<std::size_t> passes;
    detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
        if (phase.phase == "adoption.selection.complete") passes.push_back(0);
        if (phase.phase == "adoption.replay.root") ++passes.back();
    });
    draft = service.apply(draft.handle, draft.generation, adding, "Second group").draft;
    require(passes == std::vector<std::size_t>{1}, "The second group's adoption replayed more than its relation");
    passes.clear();
    (void)service.commit(opened.handle, request(draft, "final-recheck"));
    require(passes.size() >= 3 && passes.back() == 2, "The final recheck did not replay every group's relation");
}

void switch_v2_reproof_transaction(const fs::path& retained_fixture = {})
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    std::copy_n(bytes.begin() + 0x200, 44, bytes.begin() + 0x280);
    testing::put32(bytes, 0x28c, 0x4010a4);
    testing::put32(bytes, 0x2a4, 0x401090); testing::put32(bytes, 0x2a8, 0x401096);
    testing::put32(bytes, 0x211, 0x401180); testing::put32(bytes, 0x291, 0x401180);
    const auto image = parse_pe(bytes);
    auto p = testing::lifecycle_switch_project(image);
    p.extra_tables[0].rows[0][3] = "3";
    p.contributions.push_back({"allocation2", "module", "text", Rva{0x1080}, 44, SectionKind::Code, 1});
    p.contributions.push_back({"literal-storage", "module", "text", Rva{0x1160}, 64, SectionKind::ReadOnlyData, 1});
    const auto symbols = p.symbols; const auto refs = p.references;
    for (auto s : symbols) { s.id += "2"; s.name += "2"; s.contribution_id += "2"; s.rva->value += 0x80; p.symbols.push_back(s); }
    for (auto r : refs) { r.id += "2"; r.contribution_id += "2"; r.source.value += 0x80; r.target_id += "2";
        r.observed_target->value += 0x80; p.references.push_back(r); }
    p.symbols.push_back({"literal", "literal", {}, "literal-storage", Rva{0x1180}, SymbolBinding::Local, SymbolKind::Data, 4});
    p.references.push_back({"literal-ref", "allocation", Rva{0x1011}, RelocationKind::Dir32, "literal", 0, Rva{0x1180}, ReferenceState::Accepted});
    p.references.push_back({"literal-ref2", "allocation2", Rva{0x1091}, RelocationKind::Dir32, "literal", 0, Rva{0x1180}, ReferenceState::Accepted});
    const auto first = testing::lifecycle_switch_detail(image);
    auto second = Json::parse(first);
    second["owner_rva"] = "0x1080"; second["storage_end"] = "0x10ac"; second["code"][0]["rva"] = "0x1080";
    second["tables"][0]["rva"] = "0x10a4"; second["tables"][0]["symbol"] = "table2";
    second["tables"][0]["dispatches"] = Json::array({"dispatch2"});
    const auto canonical1 = prepare_function_switch_storage_v2(p, image, "function", first);
    const auto canonical2 = prepare_function_switch_storage_v2(p, image, "function2", second.dump());
    p.schema_version = 3; p.required_features["function-owned-switch-storage"] = 2;
    p.extra_tables.push_back({"evidence/switch.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"switch-proof", "function-owned-switch-storage-v2", "function", "proof-source", "1", canonical1},
         {"switch-proof2", "function-owned-switch-storage-v2", "function2", "proof-source", "2", canonical2}}});
    const auto root = directory.path / "reproof", executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}); save_project_new(p, root);
    MappingService service({{directory.path}, {directory.path}, {directory.path}});
    const auto opened = service.open_project(root, executable);
    auto draft = service.begin_draft(opened.snapshot.handle);
    const auto original = draft;
    const auto view = service.open_view(opened.snapshot.handle);
    const std::vector<SwitchStorageReproofSelection> roots{{"function", "switch-proof", first}, {"function2", "switch-proof2", second.dump()}};
    const std::vector<Operation> split{SplitOperation{{"literal-storage", Rva{0x1180}, {}, {}}, false}};
    const auto old = service.preview_switch_storage(view, "function", first, split);
    require(!old.ready && !old.refusals.empty(), "Legacy single-owner unexpectedly repaired peer proof");
    const auto prefix = service.preview_switch_storage_reproof(draft.handle, draft.generation, roots, split);
    require(prefix.ready && prefix.updates.size() == 2 && prefix.affected_evidence_ids.size() == 2
        && prefix.prerequisite_effects.size() == 1 && prefix.prerequisite_effects[0].created_ids.size() == 1,
        "Complete two-owner reproof did not return ordered native IDs: " + rpc::encode(prefix).dump());
    same_draft(original, service.draft_info(draft.handle));
    const auto tail = prefix.prerequisite_effects[0].created_ids[0];
    auto ordered = split;
    SymbolPatch symbol; symbol.name = "reviewed_literal"; symbol.contribution_id = tail; symbol.rva = Rva{0x1180};
    symbol.binding = SymbolBinding::Local; symbol.kind = SymbolKind::Data; symbol.size = std::uint64_t{4};
    ordered.emplace_back(SymbolOperation{{}, EditMode::Add, symbol});
    const auto symbol_prefix = service.preview_switch_storage_reproof(view, roots, ordered);
    require(symbol_prefix.ready && symbol_prefix.prerequisite_effects.size() == 2, "Native ID prefix composition failed");
    const auto symbol_id = symbol_prefix.prerequisite_effects[1].created_ids[0];
    ordered.emplace_back(RebindOperation{"literal-ref", symbol_id}); ordered.emplace_back(RebindOperation{"literal-ref2", symbol_id});
    const auto ready = service.preview_switch_storage_reproof(draft.handle, draft.generation, roots, ordered);
    require(ready.ready && ready.prerequisite_effects.size() == 4 && ready.candidate_digest.size() == 64,
        "Generated allocation/symbol/destination-preserving reference composition failed");
    const auto refused = [&](std::span<const SwitchStorageReproofSelection> selected, std::span<const Operation> ops) {
        const auto result = service.preview_switch_storage_reproof(draft.handle, draft.generation, selected, ops);
        require(!result.ready && result.updates.empty() && result.prerequisite_effects.empty() && result.candidate_digest.empty(),
            "Refusal exposed a partial candidate"); same_draft(original, service.draft_info(draft.handle));
    };
    refused(std::span(roots).first(1), split);
    auto mismatch = roots; mismatch[1].owner_id = "function"; refused(mismatch, split);
    auto corrupt = roots; corrupt[1].detail = "{}"; refused(corrupt, split);
    auto wrong = roots; auto wrong_json = Json::parse(first); wrong_json["image_sha256"] = std::string(64, '0'); wrong[0].detail = wrong_json.dump();
    refused(wrong, split);
    for (const auto kind : {"function-owned-switch-storage-v2", "ordinary-data-view-v1", "function-owned-comparison-storage-v1"}) {
        const std::vector<Operation> forbidden{MetadataOperation{MetadataKind::Evidence, "new-proof", EditMode::Add, {{"kind", kind}}}};
        refuses([&] { service.preview_switch_storage_reproof(view, roots, forbidden); }, ServiceErrorCode::InvalidRequest);
    }
    const std::vector<Operation> remove{MetadataOperation{MetadataKind::Evidence, "switch-proof2", EditMode::Remove, {}}};
    refuses([&] { service.preview_switch_storage_reproof(view, roots, remove); }, ServiceErrorCode::InvalidRequest);
    const std::vector<Operation> fold{FoldVerifyOperation{"fold", "digest"}};
    refuses([&] { service.preview_switch_storage_reproof(view, roots, fold); }, ServiceErrorCode::InvalidRequest);
    auto fold_draft = service.begin_draft(opened.snapshot.handle);
    ContributionPatch fold_allocation; fold_allocation.module_id = "module"; fold_allocation.section_id = "text";
    fold_allocation.rva = Rva{0x11c0}; fold_allocation.size = 8; fold_allocation.kind = SectionKind::Code;
    fold_allocation.alignment = std::uint32_t{1};
    SymbolPatch fold_symbol; fold_symbol.name = "_fold_fixture"; fold_symbol.contribution_id = "fold-allocation";
    fold_symbol.rva = Rva{0x11c0}; fold_symbol.binding = SymbolBinding::External; fold_symbol.kind = SymbolKind::Function;
    fold_symbol.size = std::uint64_t{8};
    FoldGroupPatch fold_group; fold_group.body_symbol_id = "fold-function"; fold_group.contribution_id = "fold-allocation";
    fold_group.start = Rva{0x11c0}; fold_group.size = 8; fold_group.evidence_id = "generic-fold-proof"; fold_group.provenance = "proof-source:3";
    const std::vector<Operation> fold_setup{ContributionOperation{"fold-allocation", EditMode::Add, fold_allocation},
        SymbolOperation{"fold-function", EditMode::Add, fold_symbol},
        MetadataOperation{MetadataKind::Evidence, "generic-fold-proof", EditMode::Add,
            {{"kind", "reviewed-extent"}, {"entity", "fold-function"}, {"source", "proof-source"}, {"record", "3"}, {"detail", "fixture"}}},
        FoldGroupOperation{"fold-group", EditMode::Add, fold_group}};
    fold_draft = service.apply(fold_draft.handle, fold_draft.generation, fold_setup, "Unrelated fold fixture").draft;
    const std::vector<Operation> fold_metadata{MetadataOperation{MetadataKind::Evidence, "generic-fold-proof", EditMode::Update,
        {{"detail", "forbidden proof edit"}}}};
    refuses([&] { service.preview_switch_storage_reproof(fold_draft.handle, fold_draft.generation, roots, fold_metadata); },
        ServiceErrorCode::InvalidRequest);
    service.discard(fold_draft.handle, fold_draft.generation);
    std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
    bool cancellation = false;
    try { service.preview_switch_storage_reproof(view, roots, split, &cancelled); } catch (const TaskCancelled&) { cancellation = true; }
    require(cancellation, "Reproof ignored cancellation");
    auto adoption = ordered;
    adoption[0] = SplitOperation{{"literal-storage", Rva{0x1180}, tail, {}}, false};
    adoption[1] = SymbolOperation{symbol_id, EditMode::Add, symbol};
    for (const auto& update : ready.updates)
        adoption.emplace_back(MetadataOperation{MetadataKind::Evidence, update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
    // A changed prerequisite cannot reuse the canonical proof.
    auto changed = adoption; auto bad_symbol = symbol; bad_symbol.name = "different_literal";
    changed[1] = SymbolOperation{symbol_id, EditMode::Add, bad_symbol};
    bool bad_adoption = false;
    try { service.apply(draft.handle, draft.generation, changed, "Changed prerequisite refusal"); } catch (const ValidationError&) { bad_adoption = true; }
    require(bad_adoption, "Changed prerequisite reused canonical proof"); same_draft(original, service.draft_info(draft.handle));
    auto racy = service.begin_draft(opened.snapshot.handle);
    const auto captured_generation = racy.generation;
    NativeTaskControl racing_control; bool raced = false;
    racing_control.progress = [&](const NativeTaskProgress&) {
        if (raced) return;
        raced = true;
        const std::vector<Operation> description{MetadataOperation{MetadataKind::Evidence, "racing-note", EditMode::Add,
            {{"kind", "description"}, {"entity", ""}, {"source", "proof-source"}, {"record", "3"}, {"detail", "captured race"}}}};
        std::exception_ptr failure;
        std::thread concurrent([&] {
            try { racy = service.apply(racy.handle, racy.generation, description, "Concurrent generation advance").draft; }
            catch (...) { failure = std::current_exception(); }
        });
        concurrent.join(); if (failure) std::rethrow_exception(failure);
    };
    const auto captured = service.preview_switch_storage_reproof(racy.handle, captured_generation, roots, split, &racing_control);
    require(raced && captured.ready && captured.generation == captured_generation && captured.input_digest == opened.snapshot.digest,
        "Reproof did not retain exact captured input across concurrent edit");
    refuses([&] { service.apply(racy.handle, captured_generation, adoption, "Stale captured adoption"); }, ServiceErrorCode::StaleGeneration);
    service.discard(racy.handle, racy.generation);
    draft = service.apply(draft.handle, draft.generation, adoption, "One ordinary reproof adoption").draft;
    require(service.preview(draft.handle, draft.generation, "Compare final candidate").changes.after_digest() == ready.candidate_digest,
        "Explicit native ID replay differed from preview candidate");
    { auto read = service.read(draft.handle, draft.generation);
      require(record(read.project().references, "literal-ref").target_id == symbol_id
          && record(read.project().references, "literal-ref").addend == 0, "Reference destination composition lost");
      require(function_switch_storage(read.project(), &image).size() == 2, "Adoption did not replay all image proofs"); }
    if (!retained_fixture.empty()) {
        fs::create_directories(retained_fixture);
        auto read = service.read(draft.handle, draft.generation);
        save_project_new(read.project(), retained_fixture / "project");
        write(retained_fixture / "image.exe", {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
        write(retained_fixture / "preview.json", rpc::encode(ready).dump(2));
    }
    refuses([&] { service.preview_switch_storage_reproof(draft.handle, original.generation, roots, split); }, ServiceErrorCode::StaleGeneration);
    draft = service.undo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Undo candidate").changes.after_digest() == opened.snapshot.digest,
        "Reproof undo was not atomic");
    draft = service.redo(draft.handle, draft.generation);
    require(service.preview(draft.handle, draft.generation, "Redo candidate").changes.after_digest() == ready.candidate_digest,
        "Reproof redo lost canonical candidate");
    auto other = service.begin_draft(opened.snapshot.handle);
    const std::vector<Operation> note{MetadataOperation{MetadataKind::Evidence, "unrelated-note", EditMode::Add,
        {{"kind", "description"}, {"entity", ""}, {"source", "proof-source"}, {"record", "3"}, {"detail", "unrelated"}}}};
    other = service.apply(other.handle, other.generation, note, "Unrelated saved drift").draft;
    require(service.commit(opened.handle, request(other, "reproof-private-drift")).status == OperationStatus::Committed, "Fixture drift failed");
    draft = service.rebase(draft.handle, draft.generation).draft;
    const auto diagnostics = service.check(draft.handle, draft.generation);
    for (const auto& diagnostic : diagnostics) std::cerr << diagnostic.code << ": " << diagnostic.message << '\n';
    require(diagnostics.size() == 1 && diagnostics[0].severity == Severity::Warning
        && diagnostics[0].code == "unknown-alignment" && diagnostics[0].entity_id == tail,
        "Guarded ordinary rebase produced unexpected diagnostics");
    { auto read = service.read(draft.handle, draft.generation);
      require(function_switch_storage(read.project(), &image).size() == 2, "Rebase lost original-image proof replay");
      require(record(read.project().symbols, symbol_id).contribution_id == tail, "Rebase lost native-generated ownership"); }
    std::cout << "reproof lifecycle: two-owner, native-ID composition, negatives, adoption, undo/redo/rebase passed\n";
}

void switch_v2_synchronous_limits_and_refusals()
{
    TemporaryDirectory directory;
    const auto bytes = testing::lifecycle_switch_bytes(); const auto image = parse_pe(bytes);
    const auto root = directory.path / "project", executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    save_project_new(testing::lifecycle_switch_project(image), root);
    const ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}};
    ServiceLimits limits; limits.synchronous_staging_bytes = 1;
    MappingService bounded(roots, limits);
    const auto opened = bounded.open_project(root, executable);
    const auto draft = bounded.begin_draft(opened.snapshot.handle);
    refuses([&] { bounded.preview_switch_storage(draft.handle, draft.generation, "function",
        testing::lifecycle_switch_detail(image)); }, ServiceErrorCode::LimitExceeded);
    same_draft(draft, bounded.draft_info(draft.handle));
    refuses([&] { bounded.apply(draft.handle, draft.generation, testing::lifecycle_switch_adoption(
        prepare_function_switch_storage_v2(testing::lifecycle_switch_project(image), image, "function",
            testing::lifecycle_switch_detail(image))), "Before allocation limit"); },
        ServiceErrorCode::LimitExceeded);
    same_draft(draft, bounded.draft_info(draft.handle));
    const auto deadline_root = directory.path / "deadline-project";
    save_project_new(testing::lifecycle_switch_project(image), deadline_root);
    ServiceLimits timed_limits; timed_limits.synchronous_timeout = std::chrono::seconds(1);
    MappingService timed(roots, timed_limits);
    const auto timed_project = timed.open_project(deadline_root, executable);
    const auto timed_draft = timed.begin_draft(timed_project.snapshot.handle);
    NativeTaskControl slow;
    slow.progress = [](const NativeTaskProgress& progress) {
        if (progress.phase == "draft-adopting") std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    };
    bool timed_out = false;
    try {
        (void)timed.apply(timed_draft.handle, timed_draft.generation, testing::lifecycle_switch_adoption(
            prepare_function_switch_storage_v2(testing::lifecycle_switch_project(image), image, "function",
                testing::lifecycle_switch_detail(image))), "Synchronous deadline rollback", &slow);
    } catch (const TaskCancelled&) { timed_out = true; }
    require(timed_out, "Synchronous v2 admission deadline did not cancel before adoption");
    same_draft(timed_draft, timed.draft_info(timed_draft.handle));
}

Project large_switch_project(const PeImage& image, std::size_t count)
{
    auto project = testing::lifecycle_switch_project(image);
    const auto hex32 = [](std::uint32_t value) {
        const char* digits = "0123456789abcdef"; std::string text(8, '0');
        for (int i = 7; i >= 0; --i) { text[i] = digits[value & 15]; value >>= 4; }
        return text;
    };
    constexpr std::size_t per_shard = 1500;
    const auto shards = (count + per_shard - 1) / per_shard;
    for (std::size_t shard = 0; shard < shards; ++shard) {
        const auto start = static_cast<std::uint32_t>(shard * 0x01000000);
        CsvDocument doc{"evidence/idrange-" + hex32(start) + "-" + hex32(start + 0x01000000) + ".csv",
            {"id", "kind", "entity", "source", "record", "detail"}, {}};
        for (std::size_t i = 0; i < per_shard && shard * per_shard + i < count; ++i)
            doc.rows.push_back({hex32(start + static_cast<std::uint32_t>(i)) + "-0000-4000-8000-000000000000",
                "analysis", "function", "proof-source", "1", std::string(256, 'x')});
        project.extra_tables.push_back(std::move(doc));
    }
    return project;
}

void switch_v2_final_fold_state()
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes();
    const unsigned char body[]{0xb8,1,0,0,0,0xc2,4,0};
    for (std::size_t i=0;i<sizeof(body);++i) bytes[0x3c0+i]=std::byte{body[i]};
    const auto image=parse_pe(bytes);
    auto project=testing::lifecycle_switch_project(image);
    project.schema_version=3;project.required_features["function-owned-switch-storage"]=2;
    project.contributions.push_back({"fold-allocation","module","text",Rva{0x11c0},8,SectionKind::Code,1});
    project.symbols.push_back({"fold-function","_fold",{},"fold-allocation",Rva{0x11c0},SymbolBinding::External,SymbolKind::Function,8});
    project.fold_groups.push_back({"fold-group","fold-function","fold-allocation",Rva{0x11c0},8,"fold-proof","proof-source:1",{}});
    project.fold_members.push_back({"fold-member","fold-group","fold-declaration","_fold_member",{},SymbolBinding::External,
        8,NameEvidence::CompilerGenerated,DeclarationStatus::Reviewed,"fold-member-proof","proof-source:1"});
    const auto detail=testing::lifecycle_switch_detail(image);
    const auto canonical=prepare_function_switch_storage_v2(project,image,"function",detail);
    project.extra_tables.push_back({"evidence/proofs.csv",metadata_schema(MetadataKind::Evidence).header,
        {{"fold-proof","fold-extent","fold-function","proof-source","1","Reviewed synthetic eight-byte function"},
         {"fold-member-proof","fold-correspondence","fold-function","proof-source","1","Reviewed synthetic declaration"},
         {"switch-proof","function-owned-switch-storage-v2","function","proof-source","1",canonical}}});
    verify_fold(project,image,"fold-group",fold_dependency_digest(project,"fold-group"));
    require(!project.fold_groups[0].verification_digest.empty(),"Synthetic fold was not verified");
    const auto path=directory.path/"fold-final",executable=directory.path/"image.exe";
    write(executable,{reinterpret_cast<const char*>(bytes.data()),bytes.size()});save_project_new(project,path);
    MappingService service({{directory.path},{directory.path},{directory.path}});
    const auto opened=service.open_project(path,executable);const auto view=service.open_view(opened.snapshot.handle);
    SymbolPatch rename;rename.name="_renamed_fold";
    const std::vector<Operation> prerequisites{SymbolOperation{"fold-function",EditMode::Update,rename}};
    const std::vector<SwitchStorageReproofSelection> roots{{"function","switch-proof",detail}};
    std::size_t misses=0;
    const auto ready=[&] {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase){misses=std::max(misses,phase.misses);});
        return service.preview_switch_storage_reproof(view,roots,prerequisites);
    }();
    require(ready.ready && misses==2,"Final fold invalidation caused another full proof replay: "+rpc::encode(ready).dump());
    auto draft=service.begin_draft(opened.snapshot.handle);auto adoption=prerequisites;
    for(const auto& root:ready.updates)adoption.emplace_back(MetadataOperation{MetadataKind::Evidence,root.evidence_id,EditMode::Update,{{"detail",root.detail}}});
    draft=service.apply(draft.handle,draft.generation,adoption,"Rename a verified fold dependency").draft;
    require(service.preview(draft.handle,draft.generation,"Final fold equality").changes.after_digest()==ready.candidate_digest,
        "Final-fold preview differs from cold ordinary adoption");
    {auto read=service.read(draft.handle,draft.generation);require(read.project().fold_groups[0].verification_digest.empty(),"Changed fold seal survived");}
    draft=service.undo(draft.handle,draft.generation);
    {auto read=service.read(draft.handle,draft.generation);require(!read.project().fold_groups[0].verification_digest.empty(),"Undo lost the original fold seal");}
    draft=service.redo(draft.handle,draft.generation);
    require(service.commit(opened.handle,request(draft,"final-fold-state")).after_digest==ready.candidate_digest,
        "Commit changed the final-fold candidate");
    std::cout<<"Final fold state: exact preview/cold adoption/undo/redo/commit; two full model keys passed\n";
}

void switch_v2_cold_apply_parity()
{
    TemporaryDirectory directory;
    auto bytes = testing::lifecycle_switch_bytes(); testing::SyntheticPe shape;
    testing::put32(bytes, shape.optional + 56, 0x40000); // Unmapped synthetic RVA space, never executed.
    const auto image = parse_pe(bytes);
    auto project = testing::lifecycle_switch_project(image);
    for (std::size_t i = project.symbols.size(); i < 4238; ++i)
        project.symbols.push_back({"cold-symbol-" + std::to_string(i), "unrelated", {}, {}, {}, SymbolBinding::Local, SymbolKind::Data, {}});
    for (std::size_t i = project.references.size(); i < 37705; ++i)
        project.references.push_back({"cold-reference-" + std::to_string(i), {}, Rva{0x2000 + static_cast<std::uint32_t>(i) * 4},
            RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected});
    CsvDocument evidence{"evidence/cold.csv", metadata_schema(MetadataKind::Evidence).header, {}};
    evidence.rows.reserve(56813);
    for (std::size_t i = 0; i < 56813; ++i)
        evidence.rows.push_back({"cold-evidence-" + std::to_string(i), "analysis", "cold-symbol-2", "proof-source", "1", "unrelated"});
    project.extra_tables.push_back(std::move(evidence));
    const auto detail = testing::lifecycle_switch_detail(image);
    std::string canonical;
    {
        detail::SwitchProofBudget budget; detail::ScopedSwitchProofBudget scope(budget);
        canonical = prepare_function_switch_storage_v2(project, image, "function", detail);
        require(budget.key_builds == 0 && budget.owner_steps < 262144, "Large single-owner preparation lost scan/owner-limit parity");
    }
    project.schema_version = 3; project.required_features["function-owned-switch-storage"] = 2;
    project.extra_tables.push_back({"evidence/switch.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"switch-proof", "function-owned-switch-storage-v2", "function", "proof-source", "1", canonical}}});
    // Match the captured symbol/reference and total auxiliary-row populations.
    // This makes cold indexed relation+dependency+image cost at least281404.
    std::size_t aux_rows = 0; for (const auto& table : project.extra_tables) aux_rows += table.rows.size();
    const auto native_scan = project.symbols.size() + project.references.size() + project.contributions.size();
    const auto heads = project.symbols.size() + project.references.size();
    require(aux_rows == 56815 && native_scan * 2 + aux_rows * 2 + heads * 2 > 262144,
        "Cold fixture does not expose the former per-owner indexed-startup regression");
    const auto root = directory.path / "cold", executable = directory.path / "synthetic.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    save_project_new(project, root);
    MappingService service({{directory.path}, {directory.path}, {}});
    const auto opened = service.open_project(root, executable);
    const auto view = service.open_view(opened.snapshot.handle);
    TypePatch extra; extra.name = "Cold ordinary apply synthetic opaque";
    const std::vector<Operation> prerequisites{TypeOperation{"cold-extra-type", EditMode::Add, extra}};
    const std::vector<Operation> too_many(switch_preview_prerequisite_limit + 1, prerequisites.front());
    refuses([&] { (void)service.preview_switch_storage(view, "function", detail, too_many); }, ServiceErrorCode::LimitExceeded);
    const std::vector<SwitchStorageReproofSelection> roots{{"function", "switch-proof", detail}};
    std::size_t indexed_preview = 0;
    const auto ready = [&] {
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            if (phase.phase == "dependency.auxiliary.allocate.begin") ++indexed_preview;
        });
        return service.preview_switch_storage_reproof(view, roots, prerequisites);
    }();
    require(ready.ready && ready.updates.size() == 1 && indexed_preview >= 3,
        "Large reusable structural/closure preview failed: " + rpc::encode(ready).dump());
    auto draft = service.begin_draft(opened.snapshot.handle);
    auto adoption = prerequisites;
    for (const auto& update : ready.updates)
        adoption.emplace_back(MetadataOperation{MetadataKind::Evidence, update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
    std::size_t cold_owner = 0, cold_selections = 0, cold_images = 0, cold_indexed = 0, cold_keys = 0;
    {
        // Observe ordinary service.apply; do NOT supply it a shared/reuse budget.
        // This adoption adds an unrelated type and leaves the relation's row as it
        // was, so the edit selects nothing to replay. The forged relation below shows
        // a changed row does replay. Shared startup may build indexes, charged to no
        // owner; the owner ceiling still holds.
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            cold_owner = std::max(cold_owner, phase.owner_steps); cold_keys += phase.key_builds;
            if (phase.phase == "adoption.selection.complete") ++cold_selections;
            if (phase.phase == "adoption.replay.root") ++cold_images;
            if (phase.phase == "dependency.auxiliary.allocate.begin") ++cold_indexed;
        });
        draft = service.apply(draft.handle, draft.generation, adoption, "Large cold ordinary adoption").draft;
        const auto actual = service.preview(draft.handle, draft.generation, "Large cold candidate equality").changes.after_digest();
        require(actual == ready.candidate_digest, "Large ordinary apply differs from reusable preview candidate");
    }
    require(cold_selections == 1 && cold_images == 0 && cold_owner < 262144 && cold_keys == 0,
        "Large cold ordinary apply skipped its selection, replayed an unchanged relation, used reuse keys or exceeded owner ceiling");
    {
        // The image still decides. These spans leave the last two code bytes as an
        // unknown gap, which metadata alone cannot refuse and a fresh digest does not excuse.
        auto wrong = Json::parse(ready.updates[0].detail);
        wrong["executable_size"] = "32"; wrong["code"][0]["size"] = "32";
        detail::SwitchProofBudget budget;
        wrong["dependency_digest"] = detail::switch_dependency_probe(load_project_snapshot(root).project(), "function", wrong.dump(), budget, false).digest;
        const std::vector<Operation> forged{MetadataOperation{MetadataKind::Evidence, "switch-proof", EditMode::Update, {{"detail", wrong.dump()}}}};
        std::size_t replayed = 0;
        bool refused = false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            if (phase.phase == "adoption.replay.root") ++replayed;
        });
        try { (void)service.apply(draft.handle, draft.generation, forged, "Large cold forged relation"); }
        catch (const ValidationError& error) { refused = std::string_view(error.what()).find("padding") != std::string_view::npos; }
        require(refused && replayed == 1, "Large cold adoption did not replay a changed relation on the image");
    }
    service.discard(draft.handle, draft.generation);
    require(load_project_snapshot(root).project().digest == opened.snapshot.digest, "Large cold ordinary test changed saved native fixture");
    std::cout << "Large cold ordinary apply/adoption/candidate equality passed: symbols=4238 references=37705 aux_rows=" << aux_rows
        << " max_owner=" << cold_owner << " image_passes=" << cold_images << " indexed_preview=" << indexed_preview
        << " cold_indexed=" << cold_indexed << " cold_keys=" << cold_keys << "; prerequisites over the limit refused\n";
}

void switch_v2_full_model_staging()
{
    TemporaryDirectory directory;
    const auto bytes = testing::lifecycle_switch_bytes(); const auto image = parse_pe(bytes);
    const auto root = directory.path / "large", executable = directory.path / "image.exe";
    write(executable, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    const ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}};
    auto memory_project = large_switch_project(image, 48000);
    std::uint64_t related_model = 0;
    {
        // Preserve the original all-related population as a work-budget case.
        // Persistence hash-partitions its rows; sorting all 48k dependencies
        // exceeds the separate owner ceiling even when memory admission fits.
        const auto related_root = directory.path / "related-work-budget";
        save_project_new(memory_project, related_root);
        related_model = project_model_bytes(load_project_snapshot(related_root).project());
        MappingService related_service(roots);
        const auto related = related_service.open_project(related_root, executable);
        const auto related_view = related_service.open_view(related.snapshot.handle);
        const auto related_draft = related_service.begin_draft(related.snapshot.handle);
        for (bool draft : {false, true}) {
            bool refused = false;
            try {
                if (draft) (void)related_service.preview_switch_storage(related_draft.handle, related_draft.generation,
                    "function", testing::lifecycle_switch_detail(image));
                else (void)related_service.preview_switch_storage(related_view, "function", testing::lifecycle_switch_detail(image));
            } catch (const ExportLimitError& error) {
                const std::string_view message(error.what());
                require(message.find("exhausted: owner") != message.npos
                    && message.find("owner_limit=262144") != message.npos, error.what());
                refused = true;
            }
            require(refused, "Related evidence must honor the unchanged owner-work ceiling");
            same_draft(related_draft, related_service.draft_info(related_draft.handle));
        }
        require(load_project_snapshot(related_root).project().digest == related.snapshot.digest,
            "Related-evidence work refusal changed the saved project");
        std::cout << "Related-evidence capacity: 48000 hash-partitioned rows refused atomically at owner_limit=262144\n";
    }
    // Isolate whole-model memory from owner-local dependency fanout. Retain every
    // row and its 256-byte detail, adding an unrelated native subject explicitly.
    memory_project.symbols.push_back({"memory-only-subject", "Unrelated memory admission subject", {}, {}, {},
        SymbolBinding::Local, SymbolKind::Data, {}});
    std::size_t noise_rows = 0;
    for (auto& table : memory_project.extra_tables) for (auto& row : table.rows)
        if (row.size() == 6 && row[1] == "analysis") { row[2] = "memory-only-subject"; ++noise_rows; }
    require(noise_rows == 48000, "Full-model memory fixture lost evidence rows");
    save_project_new(memory_project, root);
    const auto snapshot = load_project_snapshot(root);
    const auto model = project_model_bytes(snapshot.project());
    require(model >= related_model, "Full-model memory fixture reduced its original charged population");
    require(128 * 1024 * 1024 + 12 * model > 512 * 1024 * 1024, "Fixture must expose the original intrinsic overreservation");
    ServiceLimits memory_limits; memory_limits.synchronous_staging_bytes = 512 * 1024 * 1024;
    MappingService service(roots, memory_limits);
    const auto opened = service.open_project(root, executable);
    const auto view = service.open_view(opened.snapshot.handle);
    const auto preview = service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image));
    require(preview.ready, "Full-size single preview must fit the unchanged default budget");
    const auto draft = service.begin_draft(opened.snapshot.handle);
    const auto before = service.draft_info(draft.handle);
    const auto draft_preview = service.preview_switch_storage(draft.handle, draft.generation, "function", testing::lifecycle_switch_detail(image));
    require(draft_preview.ready, "Full-size draft preview must borrow its immutable input");
    same_draft(before, service.draft_info(draft.handle));
    NativeTaskControl cancelled; std::stop_source stop; stop.request_stop(); cancelled.stop_token = stop.get_token();
    bool stopped = false;
    try { (void)service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image), {}, &cancelled); }
    catch (const TaskCancelled&) { stopped = true; }
    require(stopped, "Preview cancellation must remain distinct");
    same_draft(before, service.draft_info(draft.handle));
    (void)service.apply(draft.handle, draft.generation, testing::lifecycle_switch_adoption(preview.detail), "Full-size adoption");
    const auto adopted = service.draft_info(draft.handle);
    require(adopted.undo.size() == 1, "Ordinary service draft must retain history");
    (void)service.rebase(draft.handle, adopted.generation);
    require(load_project_snapshot(root).project().digest == snapshot.project().digest, "Preview/apply/prepare must not publish");

    std::latch entered(1), release(1); std::exception_ptr failure;
    NativeTaskControl paused;
    paused.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "draft-adopting") { entered.count_down(); release.wait(); }
    };
    SymbolPatch rename; rename.name = "private-table-name";
    const std::vector<Operation> prerequisites{SymbolOperation{"table", EditMode::Update, rename}};
    std::jthread worker([&] {
        try { require(service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image), prerequisites, &paused).ready,
            "Held private preview failed"); }
        catch (...) { failure = std::current_exception(); entered.count_down(); }
    });
    entered.wait();
    try {
        refuses([&] { (void)service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image)); },
            ServiceErrorCode::LimitExceeded);
    } catch (...) { release.count_down(); worker.join(); throw; }
    release.count_down(); worker.join(); if (failure) std::rethrow_exception(failure);
    require(service.preview_switch_storage(view, "function", testing::lifecycle_switch_detail(image)).ready,
        "Completed requests must reclaim their charges");

    // Replay retains real two-sided CSV-document deltas, not whole models per
    // intent. Build enough measured history to exceed a deliberately tight
    // synchronous ceiling while every individual apply remains admissible.
    const auto history_root = directory.path / "history";
    auto history_project = testing::lifecycle_switch_project(image);
    history_project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",
        {"id", "kind", "entity", "source", "record", "detail"},
        {{"noise", "analysis", "", "proof-source", "1", "original"}}});
    save_project_new(history_project, history_root);
    ServiceLimits history_limits; history_limits.synchronous_staging_bytes = 128 * 1024 * 1024 + 1200 * 1024;
    MappingService history_service(roots, history_limits);
    const auto history_opened = history_service.open_project(history_root, executable);
    const auto history_view = history_service.open_view(history_opened.snapshot.handle);
    const auto history_proof = history_service.preview_switch_storage(history_view, "function", testing::lifecycle_switch_detail(image));
    auto history_draft = history_service.begin_draft(history_opened.snapshot.handle);
    history_draft = history_service.apply(history_draft.handle, history_draft.generation,
        testing::lifecycle_switch_adoption(history_proof.detail), "History proof").draft;
    for (unsigned i = 0; i < 220; ++i) {
        const std::vector<Operation> update{MetadataOperation{MetadataKind::Evidence, "noise", EditMode::Update,
            {{"detail", std::string(3500, static_cast<char>('a' + i % 26))}}}};
        history_draft = history_service.apply(history_draft.handle, history_draft.generation, update, "Retained document delta").draft;
    }
    require(history_draft.undo.size() == 221, "Real service history was dropped");
    refuses([&] { (void)history_service.rebase(history_draft.handle, history_draft.generation); }, ServiceErrorCode::LimitExceeded);
    same_draft(history_draft, history_service.draft_info(history_draft.handle));

    // Reachable at the unchanged default ceiling: a ~440 KiB unrelated CSV
    // shard, 220 one-row updates, and <1 MiB intent retain two full document
    // deltas per edit. Live rebase retains history. Publication consumes the
    // draft and must not retain/clone another unused history.
    const auto save_history_root = directory.path / "save-history";
    auto save_history_project = testing::lifecycle_switch_project(image);
    CsvDocument history_doc{"evidence/idrange-00000000-100000000.csv",
        {"id", "kind", "entity", "source", "record", "detail"}, {}};
    for (unsigned i = 0; i < 400; ++i) {
        const auto suffix = std::to_string(i);
        history_doc.rows.push_back({"00000000-0000-4000-8000-" + std::string(12 - suffix.size(), '0') + suffix,
            "analysis", "", "proof-source", "1", std::string(1024, 'x')});
    }
    save_history_project.extra_tables.push_back(std::move(history_doc));
    save_project_new(save_history_project, save_history_root);
    const auto save_history_base = load_project_snapshot(save_history_root);
    const auto wide_doc = std::ranges::find_if(save_history_base.project().extra_tables, [](const auto& doc) {
        return std::ranges::any_of(doc.rows, [](const auto& row) { return row[0] == "00000000-0000-4000-8000-000000000000"; });
    });
    require(wide_doc != save_history_base.project().extra_tables.end() && wide_doc->rows.size() == 400,
        "Saved-history fixture must load all400 rows into one actual native shard");
    MappingService save_history_service(roots);
    const auto save_history_opened = save_history_service.open_project(save_history_root, executable);
    const auto save_history_view = save_history_service.open_view(save_history_opened.snapshot.handle);
    const auto save_history_proof = save_history_service.preview_switch_storage(save_history_view, "function", testing::lifecycle_switch_detail(image));
    auto save_history_draft = save_history_service.begin_draft(save_history_opened.snapshot.handle);
    save_history_draft = save_history_service.apply(save_history_draft.handle, save_history_draft.generation,
        testing::lifecycle_switch_adoption(save_history_proof.detail), "Saved history proof").draft;
    for (unsigned i = 0; i < 220; ++i) {
        const std::vector<Operation> update{MetadataOperation{MetadataKind::Evidence, "00000000-0000-4000-8000-000000000000", EditMode::Update,
            {{"detail", std::string(3500, static_cast<char>('a' + i % 26))}}}};
        save_history_draft = save_history_service.apply(save_history_draft.handle, save_history_draft.generation, update, "Saved document delta").draft;
    }
    save_history_draft = save_history_service.rebase(save_history_draft.handle, save_history_draft.generation).draft;
    require(save_history_draft.undo.size() == 221, "Live draft lost its retained history during rebase");
    const auto expected_saved = save_history_service.preview(save_history_draft.handle, save_history_draft.generation,
        "Expected saved history candidate").changes.after_digest();
    const auto saved_history = save_history_service.commit(save_history_opened.handle,
        request(save_history_draft, "saved-history-limit"));
    require(saved_history.status == OperationStatus::Committed && saved_history.after_digest == expected_saved,
        "Commit retained an unused second history or changed the final candidate");
    require(save_history_service.operation_status(save_history_opened.handle, "saved-history-limit").status == OperationStatus::Committed
        && load_project_snapshot(save_history_root).project().digest == expected_saved
        && expected_saved != save_history_base.project().digest, "History-free replay lost its atomic publication outcome");
    std::cout << "Saved history: 221 retained live groups; exact publication without a second undo history\n";

    const auto oversized_root = directory.path / "oversized";
    save_project_new(large_switch_project(image, 144000), oversized_root);
    const auto oversized = service.open_project(oversized_root, executable);
    const auto oversized_view = service.open_view(oversized.snapshot.handle);
    refuses([&] { (void)service.preview_switch_storage(oversized_view, "function", testing::lifecycle_switch_detail(image)); },
        ServiceErrorCode::LimitExceeded);
    std::cout << "Full-model staging: model=" << model << " old_preview=" << 128 * 1024 * 1024 + 12 * model
        << " phase_preview=" << 128 * 1024 * 1024 + 4 * model << '\n';
}

int private_real_switch_reproof(const fs::path& root, const fs::path& image_path, const fs::path& request_path, bool preview_only = false)
{
    std::ifstream stream(request_path); Json request; stream >> request;
    const auto snapshot = load_project_snapshot(root);
    if (request.contains("expected_input_digest"))
        require(snapshot.project().digest == request.at("expected_input_digest").get<std::string>(), "Private copied input guard differs");
    MappingService service({{root.parent_path()}, {image_path.parent_path()}, {}});
    const auto opened = service.open_project(root, image_path);
    const auto view = service.open_view(opened.snapshot.handle);
    const auto roots = rpc::decode_switch_storage_reproof_roots(request.at("roots"));
    const auto prerequisites = request.contains("prerequisite_operations") && !request.at("prerequisite_operations").empty()
        ? rpc::decode_operation_batch(request.at("prerequisite_operations"), snapshot.project().image) : std::vector<Operation>{};
    Json phases = Json::array();
    const auto trace = [&](const detail::SwitchProofPhase& p) {
        phases.push_back({{"phase", p.phase}, {"steps", p.steps}, {"owner_steps", p.owner_steps},
            {"staging", p.staging}, {"retained", p.retained}, {"hits", p.hits}, {"misses", p.misses},
            {"upgrades", p.upgrades}, {"before_reused", p.before_reused}, {"post_reused", p.post_reused}, {"key_builds", p.key_builds}});
    };
    Json receipt{{"captured_digest", snapshot.project().digest}, {"ready", false}, {"adopted", false}, {"preview_only", preview_only}};
    int status = 2;
    try {
        const auto result = [&] {
            detail::ScopedSwitchProofTrace observer(trace);
            return service.preview_switch_storage_reproof(view, roots, prerequisites);
        }();
        receipt["preview"] = rpc::encode(result); receipt["ready"] = result.ready;
        if (result.ready && request.contains("expected_created_ids")) {
            const auto expected = request.at("expected_created_ids").get<std::vector<std::vector<StableId>>>();
            require(result.prerequisite_effects.size() >= expected.size(), "Private generated-ID prefix effects missing");
            for (std::size_t i = 0; i < expected.size(); ++i)
                require(result.prerequisite_effects[i].created_ids == expected[i], "Private native generated-ID replay differs");
        }
        if (result.ready && request.contains("expected_affected_evidence_ids")) {
            auto expected = request.at("expected_affected_evidence_ids").get<std::vector<StableId>>();
            auto actual = result.affected_evidence_ids; std::ranges::sort(expected); std::ranges::sort(actual);
            require(actual == expected, "Private copied cohort affected closure differs");
        }
        if (result.ready && preview_only) status = 0;
        if (result.ready && !preview_only) {
            auto draft = service.begin_draft(opened.snapshot.handle);
            auto operations = prerequisites;
            for (const auto& update : result.updates)
                operations.emplace_back(MetadataOperation{MetadataKind::Evidence, update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
            receipt["apply_phases"] = Json::array();
            const auto applied = [&] {
                detail::ScopedSwitchProofTrace observer([&](const detail::SwitchProofPhase& p) {
                    receipt["apply_phases"].push_back({{"phase", p.phase}, {"steps", p.steps}, {"owner_steps", p.owner_steps},
                        {"staging", p.staging}, {"retained", p.retained}});
                });
                return service.apply(draft.handle, draft.generation, operations, "Private captured minimal reproof replay");
            }();
            draft = applied.draft;
            receipt["adopted"] = true; receipt["applied_operation"] = rpc::encode(applied.operation);
            const auto digest = service.preview(draft.handle, draft.generation, "Private final candidate equality").changes.after_digest();
            receipt["adopted"] = true; receipt["adopted_digest"] = digest;
            receipt["candidate_equal"] = digest == result.candidate_digest;
            require(digest == result.candidate_digest, "Private captured ordinary adoption differs from preview");
            if (request.contains("audit_symbol_ids")) {
                auto read = service.read(draft.handle, draft.generation); const auto& after = read.project(); const auto& before = snapshot.project();
                require(after.references.size() == before.references.size(), "Private cohort changed reference count");
                for (std::size_t i = 0; i < before.references.size(); ++i)
                    require(rpc::encode(after.references[i]) == rpc::encode(before.references[i]), "Private cohort edited a reference row");
                require(after.symbols.size() == before.symbols.size(), "Private cohort changed symbol identities");
                for (std::size_t i = 0; i < before.symbols.size(); ++i) {
                    auto a = rpc::encode(after.symbols[i]), b = rpc::encode(before.symbols[i]);
                    a.erase("contribution"); b.erase("contribution"); a.erase("size"); b.erase("size");
                    require(a == b, "Private cohort changed a symbol name/identity/address/contract");
                }
                require(after.extra_tables.size() == before.extra_tables.size(), "Private cohort changed auxiliary table count");
                std::set<StableId> selected; for (const auto& selection : roots) selected.insert(selection.evidence_id);
                for (std::size_t t = 0; t < before.extra_tables.size(); ++t) {
                    const auto& a = after.extra_tables[t]; const auto& b = before.extra_tables[t];
                    require(a.path == b.path && a.header == b.header && a.rows.size() == b.rows.size(), "Private cohort changed auxiliary layout");
                    for (std::size_t r = 0; r < b.rows.size(); ++r) {
                        if (b.path.starts_with("evidence/") && b.rows[r].size() == 6 && selected.contains(b.rows[r][0])) {
                            require(a.rows[r].size() == 6 && std::equal(a.rows[r].begin(), a.rows[r].begin() + 5, b.rows[r].begin()),
                                "Private cohort changed Evidence family/identity/provenance");
                            auto old_detail = Json::parse(b.rows[r][5]), new_detail = Json::parse(a.rows[r][5]);
                            old_detail.erase("dependency_digest"); new_detail.erase("dependency_digest");
                            require(old_detail == new_detail, "Private cohort changed proof geometry/uncertainties");
                        } else require(a.rows[r] == b.rows[r], "Private cohort changed unselected auxiliary row");
                    }
                }
                require(after.fold_groups == before.fold_groups && after.fold_members == before.fold_members
                    && after.fold_choices == before.fold_choices && after.fold_emissions == before.fold_emissions
                    && after.comparison_units == before.comparison_units, "Private cohort changed fold family records");
                receipt["audit_references_unchanged"] = after.references.size();
                receipt["audit_symbol_contracts_unchanged"] = after.symbols.size();
                receipt["audit_auxiliary_except_selected_details_unchanged"] = true; receipt["audit_fold_records_unchanged"] = true;
                receipt["symbols"] = Json::array(); receipt["contributions"] = Json::array();
                for (const auto& id : request.at("audit_symbol_ids")) receipt["symbols"].push_back(rpc::encode(record(after.symbols, id.get<std::string>())));
                for (const auto& id : request.at("audit_contribution_ids")) receipt["contributions"].push_back(rpc::encode(record(after.contributions, id.get<std::string>())));
            }
            service.discard(draft.handle, draft.generation); status = 0;
        }
    } catch (const std::exception& error) { receipt["error"] = error.what(); }
    receipt["phases"] = std::move(phases);
    receipt["capture_unchanged"] = load_project_snapshot(root).project().digest == snapshot.project().digest;
    require(receipt["capture_unchanged"].get<bool>(), "Private captured replay changed native files");
    std::cout << receipt.dump(2) << '\n';
    return status;
}

int private_real_switch_preview(const fs::path& root, const fs::path& image_path, const fs::path& request_path)
{
    std::ifstream stream(request_path); Json request; stream >> request;
    if (request.contains("request")) request = request.at("request");
    const auto snapshot = load_project_snapshot(root);
    const ServiceRoots roots{{root.parent_path()}, {image_path.parent_path()}, {}};
    MappingService service(roots);
    const auto opened = service.open_project(root, image_path);
    const auto view = service.open_view(opened.snapshot.handle);
    const auto prerequisites = request.contains("prerequisite_operations")
        ? rpc::decode_operation_batch(request.at("prerequisite_operations"), snapshot.project().image) : std::vector<Operation>{};
    const auto preview = service.preview_switch_storage(view, request.at("owner_id").get<std::string>(),
        request.at("detail").get<std::string>(), prerequisites);
    require(preview.ready, "Private full-project preview refused semantic proof");
    require(load_project_snapshot(root).project().digest == snapshot.project().digest, "Private preview changed mapping bytes");
    const auto model = project_model_bytes(snapshot.project());
    std::cout << Json{{"ready", preview.ready}, {"model_bytes", model}, {"old_view_charge", 128 * 1024 * 1024 + 12 * model},
        {"base_digest", preview.base_digest}, {"input_digest", preview.input_digest}, {"dependency_digest", preview.dependency_digest},
        {"detail", preview.detail}, {"native_unchanged", true}}.dump(2) << '\n';
    return 0;
}

int source_preview_owned(const fs::path& root, const fs::path& image_path, const fs::path& request_path,
                         bool storage = false)
{
    std::ifstream stream(request_path, std::ios::binary);
    Json request;
    stream >> request;
    const auto snapshot = load_project_snapshot(root);
    MappingService service({{root.parent_path()}, {image_path.parent_path()}, {}});
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        const auto opened = service.open_project(root, image_path);
        const auto view = service.open_view(opened.snapshot.handle);
        auto descriptor = request;
        if (scenario == 1) {
            if (storage)
                descriptor["code"][0]["size"] = "1";
            else
                descriptor["view"]["token"] = "Unsupported token";
        }
        auto proposed = descriptor.dump();
        std::string owner = storage ? "function" : "hint";
        SymbolPatch rename;
        rename.name = "_callback_event_names";
        std::vector<Operation> prerequisites{
            SymbolOperation{scenario == 3 ? "missing-symbol" : storage ? "table" : "view", EditMode::Update, rename}};
        std::stop_source stop;
        NativeTaskControl control;
        control.stop_token = stop.get_token();
        unsigned deliveries = 0;
        control.progress = [&](const NativeTaskProgress& progress) {
            require(progress.phase == (storage ? "storage-proof-preview-owned" : "source-classification-preview-owned"),
                    "Proof exposed borrowed inputs to observers");
            ++deliveries;
            proposed.clear();
            owner.clear();
            prerequisites.clear();
            control.progress = {};
            service.close_view(view);
            service.close_snapshot(opened.snapshot.handle);
            service.close_project(opened.handle);
            if (scenario == 2)
                stop.request_stop();
        };
        bool cancelled = false;
        try {
            const auto result = service.preview_switch_storage(view, owner, proposed, prerequisites, &control);
            require(scenario != 2 && result.ready == (scenario == 0),
                    "Owned proof delivery changed readiness");
            require(result.owner_id == (storage ? "function" : "hint") && result.image_sha256 == snapshot.project().image.sha256,
                    "Owned proof lost source identity");
            require(result.compiler_basis == snapshot.project().required_features.contains("post-link-patches"),
                    "Owned proof basis differs");
            require((result.compiler_basis && scenario != 3) == !result.compiler_patch_set_sha256.empty(),
                    "Owned proof lost capture identity");
        } catch (const TaskCancelled&) {
            cancelled = true;
        }
        require(cancelled == (scenario == 2) && deliveries == 1, "Owned proof cancellation/delivery differs");
    }
    require(load_project_snapshot(root).project().digest == snapshot.project().digest,
            "Owned preview modified canonical input");
    std::cout << "Owned proof ready/refusal/cancel delivery and released input handles passed\n";
    return 0;
}

} // namespace

// A names list of 5,000 rows is one undoable group, past the 1,024-operation cap, and saves through the journal.
void names_list_bulk_group()
{
    TemporaryDirectory directory;
    const auto bytes = testing::names_list_image();
    const auto image_path = directory.path / "names.exe", project_path = directory.path / "project";
    const auto imports = directory.path / "imports";
    fs::create_directory(imports);
    write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    save_project_new(create_project(parse_pe(bytes), "Names list service", "names.exe"), project_path);
    std::string text = "address,name,size\n";
    for (unsigned i = 0; i < 5000; ++i)
        text += testing::names_hex(testing::names_base + testing::names_bss + 4 * i) + ",_v" + std::to_string(i) + ",4\n";
    text += "0x40400G,_typo\n";
    const auto list = imports / "names.csv";
    write(list, text);
    write(directory.path / "outside.csv", text);
    ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}, {}, {imports}};
    MappingService service(roots);
    const auto opened = service.open_project(project_path, image_path);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    refuses([&] { (void)service.preview_names_list(draft.handle, draft.generation, directory.path / "outside.csv"); },
            ServiceErrorCode::InvalidPath);
    const auto preview = service.preview_names_list(draft.handle, draft.generation, list);
    require(!preview.needs_confirmation && preview.counts.added == 5000 && preview.counts.skipped == 1 && preview.digest.size() == 64,
            "The names list preview has the wrong counts");
    require(preview.rows.total == 1 && preview.rows.entries.at(0).line == 5002
                && preview.rows.entries.at(0).reason.find("hex") != std::string::npos,
            "The preview does not page the skipped row with its line and reason");
    const auto changes = service.preview_names_list(draft.handle, draft.generation, list, NamesListRows::Changes, {0, 3});
    require(changes.rows.total == 5000 && changes.rows.entries.size() == 3 && changes.rows.next_offset == 3,
            "The rows that would change are not paged");
    const auto unchanged_draft = service.draft_info(draft.handle);
    require(unchanged_draft.generation == draft.generation && !unchanged_draft.dirty, "A preview changed the draft");
    refuses([&] { (void)service.apply_names_list(draft.handle, draft.generation, list, std::string(64, '0'), "Stale"); },
            ServiceErrorCode::Conflict);
    const auto start = std::chrono::steady_clock::now();
    const auto applied = service.apply_names_list(draft.handle, draft.generation, list, preview.digest, "Add names from names.csv");
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cout << "names list of 5,000 rows applied through the service in " << seconds << " s\n";
    require(applied.operation.changed && applied.draft.generation == draft.generation + 1 && applied.draft.undo.size() == 1,
            "5,000 names did not apply as one undo step");
    require(service.read(applied.draft.handle, applied.draft.generation).project().symbols.size() == 5000,
            "Not every name reached the draft");
    const auto replacement = imports / "long-replacement.csv";
    write(replacement, testing::names_hex(testing::names_base + testing::names_bss) + ',' + std::string(1100, 'L') + "\n");
    const std::array<std::size_t, 1> selected{1};
    refuses([&] { (void)service.preview_names_list(applied.draft.handle, applied.draft.generation, replacement,
        NamesListRows::Skipped, {}, nullptr, selected, 1024); }, ServiceErrorCode::LimitExceeded);
    require(service.draft_info(applied.draft.handle).generation == applied.draft.generation,
        "An oversized exact review changed the draft");
    const auto again = service.preview_names_list(applied.draft.handle, applied.draft.generation, list);
    require(again.counts.added == 0 && again.counts.unchanged == 5000 && again.digest != preview.digest,
            "The same list on the applied draft would change something");
    const auto repeated = service.apply_names_list(applied.draft.handle, applied.draft.generation, list, again.digest, "Again");
    require(!repeated.operation.changed && repeated.draft.generation == applied.draft.generation
                && repeated.draft.undo.size() == 1,
            "Applying the same list twice changed the draft");
    const auto undone = service.undo(applied.draft.handle, applied.draft.generation);
    require(undone.undo.empty() && service.read(undone.handle, undone.generation).project().symbols.empty(),
            "One undo did not remove the whole names list");
    const auto redone = service.redo(undone.handle, undone.generation);
    const auto committed = service.commit(opened.handle, {redone.handle, redone.generation, "names-list-commit", "Save names"});
    require(committed.status == OperationStatus::Committed, "The names list group did not commit: " + committed.message);
    const auto saved = load_project_snapshot(project_path);
    require(saved.project().symbols.size() == 5000, "The saved project does not hold every name");
}

struct NamesListServiceFixture {
    TemporaryDirectory directory;
    fs::path image_path = directory.path / "names.exe", project_path = directory.path / "project";
    fs::path imports = directory.path / "imports";
    ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}, {}, {imports}};
    explicit NamesListServiceFixture(std::string_view name)
    {
        const auto bytes = testing::names_list_image();
        fs::create_directory(imports);
        write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
        save_project_new(create_project(parse_pe(bytes), std::string(name), "names.exe"), project_path);
    }
    fs::path list(std::string_view name, const std::string& text) const
    {
        const auto path = imports / std::string(name);
        write(path, text);
        return path;
    }
};

// Few of a list's functions are called anywhere: the preview warns, and apply needs the user's explicit yes.
void names_list_needs_confirmation()
{
    const NamesListServiceFixture fixture("Names list confirmation");
    std::string doubtful;
    for (unsigned i = 0; i < 25; ++i)
        doubtful += testing::names_hex(testing::names_base + testing::names_function(i) + 3) + ",_r" + std::to_string(i) + "\n";
    const auto list = fixture.list("doubtful.csv", doubtful);
    MappingService service(fixture.roots);
    const auto opened = service.open_project(fixture.project_path, fixture.image_path);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    const auto asked = service.preview_names_list(draft.handle, draft.generation, list);
    require(asked.needs_confirmation && !asked.warnings.empty() && asked.counts.added == 25,
            "A names list whose functions nothing calls was not marked for confirmation");
    refuses([&] { (void)service.apply_names_list(draft.handle, draft.generation, list, asked.digest, "Doubtful"); },
            ServiceErrorCode::InvalidRequest);
    const auto confirmed = service.apply_names_list(draft.handle, draft.generation, list, asked.digest, "Doubtful", true);
    require(confirmed.operation.changed
                && service.read(confirmed.draft.handle, confirmed.draft.generation).project().symbols.size() == 25,
            "A confirmed names list was not applied");
}

// A committed names list is kept in the operation journal, and the journal must read back when the project
// opens again, however many names the list added. A rebase that cannot replay the list says what to do.
void names_list_journal_reads_back()
{
    const NamesListServiceFixture fixture("Names list journal");
    const auto& image_path = fixture.image_path;
    const auto& project_path = fixture.project_path;
    const auto& roots = fixture.roots;
    constexpr unsigned count = 5000;
    std::string text;
    text.reserve(std::size_t{count} * 24);
    for (unsigned i = 0; i < count; ++i)
        text += testing::names_hex(testing::names_base + testing::names_bss + 4 * i) + ",_v" + std::to_string(i) + ",4\n";
    const auto list = fixture.list("names.csv", text);
    const std::string operation = "names-list-journal";
    {
        MappingService service(roots);
        const auto opened = service.open_project(project_path, image_path);
        const auto draft = service.begin_draft(opened.snapshot.handle);
        const auto preview = service.preview_names_list(draft.handle, draft.generation, list);
        const auto applied = service.apply_names_list(draft.handle, draft.generation, list, preview.digest, "Add names");
        // Another commit moves the project; a rebase of the names list draft says what to do.
        const auto other = service.begin_draft(opened.snapshot.handle);
        const auto one = fixture.list("one.csv", testing::names_hex(testing::names_base + testing::names_function(0)) + ",_first\n");
        const auto one_plan = service.preview_names_list(other.handle, other.generation, one);
        const auto one_applied = service.apply_names_list(other.handle, other.generation, one, one_plan.digest, "Add one name");
        const auto moved = service.commit(opened.handle, {one_applied.draft.handle, one_applied.draft.generation,
                                                          "names-list-other", "Save one name"});
        require(moved.status == OperationStatus::Committed && moved.snapshot, "The other names list did not commit");
        try {
            (void)service.rebase(applied.draft.handle, applied.draft.generation);
            require(false, "A names list draft rebased onto a changed mapping");
        } catch (const ServiceError& error) {
            const std::string what = error.what();
            require(error.code() == ServiceErrorCode::Conflict
                        && what.find("The mapping changed after this bulk change was prepared. Discard the draft and apply the change again.") != std::string::npos
                        && what.find("import") == std::string::npos,
                    "The rebase refusal does not say what to do: " + what);
        }
        const auto fresh = service.begin_draft(moved.snapshot->handle);
        const auto again = service.preview_names_list(fresh.handle, fresh.generation, list);
        const auto added = service.apply_names_list(fresh.handle, fresh.generation, list, again.digest, "Add names");
        const auto committed = service.commit(opened.handle, {added.draft.handle, added.draft.generation, operation, "Save names"});
        require(committed.status == OperationStatus::Committed, "The names list did not commit: " + committed.message);
    }
    const auto path = project_path / ".local" / "diffzilla" / "service" / "operations" / (sha256(operation) + ".json");
    std::ifstream input(path, std::ios::binary); auto ledger = Json::parse(input); input.close();
    auto& group = ledger.at("groups").at(0);
    require(group.contains("bulk") && !group.contains("bulk_import"), "A new journal entry still says import: " + group.dump().substr(0, 400));
    const auto reopen = [&](std::string_view what) {
        MappingService restarted(roots);
        const auto opened = restarted.open_project(project_path, image_path);
        require(!opened.mutation_frozen && restarted.operation_status(opened.handle, operation).status == OperationStatus::Committed,
                "The project froze after " + std::string(what));
        const auto draft = restarted.begin_draft(opened.snapshot.handle);
        const auto plan = restarted.preview_names_list(draft.handle, draft.generation, list);
        require(plan.counts.unchanged == count, "The reopened project lost the names after " + std::string(what));
    };
    require(group.at("bulk").at("created_count") == count + 1, "The journal does not count every record the list added");
    reopen("a names list commit");
    // A list of 400,001 names writes this same entry with the count 400,002 (the names and the list's source
    // row), one past the reader's old cap. A real list that large takes about 40 s in this test, so the count
    // is set in the stored entry, and its hash with it. A journal written before the key "bulk" calls the entry
    // "bulk_import". Those obsolete groups are dropped; current bulk groups still read.
    group["bulk"]["created_count"] = 400'002;
    ledger["intent_hash"] = sha256(ledger.at("groups").dump());
    write(path, ledger.dump() + '\n');
    reopen("a journal entry of 400,002 records");
    for (const auto* key : {"import", "bulk_import", "assignment", "legacy-filter", "legacy-empty-ids", "legacy-state", "legacy-relocation"}) for (const auto* status : {"intent", "prepared", "unknown", "committed", "returned"}) {
        auto old = ledger;
        auto& old_group = old["groups"][0];
        if (std::string_view(key).starts_with("legacy-")) {
            old["version"] = 2; old.erase("changed_count"); old.erase("changed_digest");
            Json retired_request = {{"op", "decide"}, {"state", "accepted"}, {"module", "synthetic-module"}};
            if (std::string_view(key) == "legacy-empty-ids") { retired_request["id"] = Json::array(); retired_request["unbound_only"] = false; }
            if (std::string_view(key) == "legacy-state") retired_request = {{"op", "decide"}, {"state", "unresolved"}, {"id", Json::array({"synthetic-field"})}};
            if (std::string_view(key) == "legacy-relocation") retired_request = {{"op", "relocation"}, {"id", "synthetic-field"}, {"state", "unresolved"}};
            old_group["operations"] = Json::array({retired_request}); old_group.erase("bulk");
            old_group["effects"] = Json::array({Json{{"created_ids", Json::array()}, {"decided_references", "0x0"}}});
        } else { old_group[key] = old_group["bulk"]; old_group.erase("bulk"); }
        old["intent_hash"] = sha256(old["groups"].dump());
        const bool returned = std::string_view(status) == "returned";
        old["status"] = returned ? "committed" : status; old["publication_returned"] = returned;
        write(path, old.dump() + '\n');
        // A syntactically valid filename with the wrong identity must be refused before any drop.
        const auto wrong = path.parent_path() / (sha256("wrong-identity") + ".json");
        fs::rename(path, wrong);
        { MappingService mismatch(roots);
          require(mismatch.open_project(project_path, image_path).mutation_frozen && fs::exists(wrong),
                  "An obsolete entry bypassed the filename identity check"); }
        fs::rename(wrong, path);
#ifdef _WIN32
        const auto locked = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        require(locked != INVALID_HANDLE_VALUE, "Cannot hold obsolete journal against deletion");
#endif
        MappingService restarted(roots);
        const auto opened = restarted.open_project(project_path, image_path);
        require(!opened.mutation_frozen, "An obsolete operation journal froze the project");
        require(returned ? opened.warnings.empty() : (!opened.warnings.empty() && opened.warnings.front().find("from an older version was dropped") != std::string::npos),
                "An unfinished obsolete operation was dropped without a visible warning");
#ifdef _WIN32
        require(fs::exists(path), "The held journal did not exercise a failed delete");
        CloseHandle(locked);
#else
        require(!fs::exists(path), "An obsolete journal was not deleted");
#endif
        const auto draft = restarted.begin_draft(opened.snapshot.handle);
        require(restarted.preview_names_list(draft.handle, draft.generation, list).counts.unchanged == count,
                "Dropping an obsolete journal changed the mapping");
    }

}

// operation.status lists the changed IDs of a compact operation, one with a bulk change, from its receipt and compares
// them with the count and digest in the journal. The IDs of the lead operation are what release 0.4.3 stores for it.
void compact_operation_ids()
{
    TemporaryDirectory directory;
    const auto bytes = testing::names_list_image();
    const auto image_path = directory.path / "names.exe", project_path = directory.path / "project";
    const auto imports = directory.path / "imports";
    fs::create_directory(imports);
    write(image_path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    auto project = create_project(parse_pe(bytes), "Compact operation", "names.exe");
    project.id = "project";
    const auto data = std::ranges::find(project.sections, Rva{testing::names_data}, &LogicalSection::start);
    require(data != project.sections.end(), "The fixture image has no data section");
    project.modules = {{"module", "main", "main.obj", "modules/main.toml"}, {"exsup", "exsup", "exsup.obj", "modules/exsup.toml"}};
    project.contributions = {{"data", "module", data->id, Rva{testing::names_data}, 0x40, SectionKind::Data, 4}};
    project.symbols = {
        {"item", "_item", "", "data", Rva{testing::names_data + 8}, SymbolBinding::External, SymbolKind::Data, 4},
        {"other", "_other", "", "data", Rva{testing::names_data + 16}, SymbolBinding::External, SymbolKind::Data, 4},
        {"plain", "_plain", "", "", {}, SymbolBinding::External, SymbolKind::Data},
        {"fixed", "__except_list", "", "", {}, SymbolBinding::External, SymbolKind::Data}};
    project.symbols.back().absolute_value = 0;
    project.required_features["absolute-references"] = 1;
    project.schema_version = 3;
    save_project_new(project, project_path);
    const ServiceRoots roots{{directory.path}, {directory.path}, {directory.path}, {}, {imports}};

    using Ids = std::vector<StableId>;
    const auto listed = [](const MappingService& service, const ProjectInfo& opened, std::string_view operation) {
        return service.operation_ids(opened.handle, operation, {0, 256}).entries;
    };
    const auto ledger = [&](std::string_view operation) {
        std::ifstream input(project_path / ".local" / "diffzilla" / "service" / "operations" / (sha256(operation) + ".json"), std::ios::binary);
        return Json::parse(input);
    };
    const auto same = [](const Ids& ids, const Ids& expected, std::string_view what) {
        std::string text;
        for (const auto& id : ids) text += " " + id;
        require(ids == expected, std::string(what) + " lists other changed IDs:" + text);
    };
    std::map<std::string, Ids> operations;
    {
        MappingService service(roots);
        const auto opened = service.open_project(project_path, image_path);
        unsigned added = 0;
        // One name from a names list, which is a bulk change, and one symbol edit.
        const auto save = [&](const std::string& operation, std::string_view symbol, const SymbolPatch& patch, bool back_and_forward) {
            const auto list = imports / (operation + ".csv");
            write(list, testing::names_hex(testing::names_base + testing::names_bss + 4 * added) + ",_v" + std::to_string(added) + ",4\n");
            ++added;
            auto draft = service.begin_draft(service.refresh(opened.handle).handle);
            const auto preview = service.preview_names_list(draft.handle, draft.generation, list);
            draft = service.apply_names_list(draft.handle, draft.generation, list, preview.digest, "Add a name").draft;
            draft = apply(service, draft, {SymbolOperation{std::string(symbol), EditMode::Update, patch}});
            if (back_and_forward) {
                draft = service.undo(draft.handle, draft.generation);
                draft = service.redo(draft.handle, draft.generation);
            }
            const auto committed = service.commit(opened.handle, request(draft, operation));
            require(committed.status == OperationStatus::Committed, operation + " did not commit: " + committed.message);
            const auto entry = ledger(operation);
            require(entry.contains("changed_digest") && entry.at("changed_ids").empty(), operation + " is not a compact operation");
            operations[operation] = listed(service, opened, operation);
            return committed.receipt_id;
        };
        const auto reverse = [&](const std::string& operation, const std::string& receipt) {
            const auto draft = service.begin_reversal(opened.handle, receipt, "Reverse a save");
            const auto committed = service.commit(opened.handle, request(draft, operation));
            require(committed.status == OperationStatus::Committed, operation + " did not commit: " + committed.message);
            operations[operation] = listed(service, opened, operation);
            return committed.receipt_id;
        };
        SymbolPatch lead; lead.lead = 4;
        save("lead", "item", lead, true);
        SymbolPatch unled; unled.lead = 0;
        save("unled", "item", unled, true);
        SymbolPatch owner; owner.absolute_module_id = "exsup";
        save("owner", "fixed", owner, true);
        SymbolPatch cleared; cleared.absolute_module_id = "";
        const auto clear = save("clear", "fixed", cleared, true);
        // Undo and redo of the saved change, by its receipt.
        const auto undone = reverse("undo", clear);
        require(record(load_project(project_path).symbols, "fixed").absolute_module_id == "exsup", "The undo did not bring the module back");
        (void)reverse("redo", undone);
        require(record(load_project(project_path).symbols, "fixed").absolute_module_id.empty(), "The redo did not clear the module again");
    }
    same(operations.at("lead"), {"93fa7f53-8b39-263b-dbc9-9e09143967b0", "caa0f2b1-399c-be02-b836-3f8d893df16f", "fixed", "item", "other",
                                 "plain", "project"}, "The first lead");
    require(ledger("lead").at("changed_digest") == "b6fd2a2513a66821e19f7a6f555e56cf5ef805e2f5ae55ebf2018060026c8fc9",
            "The journal's digest differs from release 0.4.3: " + ledger("lead").dump());
    same(operations.at("unled"), {"4695490a-47d1-d25d-e2c2-05b2772682e1", "caa0f2b1-399c-be02-b836-3f8d893df16f",
                                  "cb7f1b09-ad6a-b1fa-c69b-37c19a526f95", "fixed", "item", "other", "plain", "project"}, "The last lead");
    require(ledger("unled").at("changed_digest") == "1df496e0c295ac7ed1eb58419500051ca1eed5e83686bdb95af93b7f80e15e90",
            "The journal's digest differs from release 0.4.3: " + ledger("unled").dump());
    // Only the edited symbol, the new name and its source: the other symbols of the file have the same values.
    same(operations.at("owner"), {"714ee446-98ac-27cf-d436-e70d75a562b4", "9b34a78c-1342-072f-9e59-4a661bf54a8b", "fixed", "project"},
         "The first defining module");
    same(operations.at("clear"), {"68c7d463-d939-3752-93d2-21151fc6c2e1", "ae58eb36-df4a-1f44-3c0b-ccffd1f1667a", "fixed", "project"},
         "The last cleared defining module");
    same(operations.at("undo"), operations.at("clear"), "The undo");
    same(operations.at("redo"), operations.at("clear"), "The redo");
    // A service that opens the project again reads the journal and gives the same lists.
    {
        MappingService restarted(roots);
        const auto reopened = restarted.open_project(project_path, image_path);
        for (const auto& [operation, ids] : operations) same(listed(restarted, reopened, operation), ids, operation + " after a restart");
    }
    // The fence still refuses a journal entry whose digest does not match its receipt.
    const auto path = project_path / ".local" / "diffzilla" / "service" / "operations" / (sha256("owner") + ".json");
    auto damaged = ledger("owner");
    damaged["changed_digest"] = sha256("other identities");
    write(path, damaged.dump() + '\n');
    MappingService checking(roots);
    const auto fenced = checking.open_project(project_path, image_path);
    refuses([&] { (void)listed(checking, fenced, "owner"); }, ServiceErrorCode::MutationFrozen);
}

void names_list_budgets_and_cancelled_adoption() {
    const NamesListServiceFixture fixture("Names list admission");
    const auto list = fixture.list("bounded.csv", testing::names_hex(testing::names_base + testing::names_bss) + ",_native,4,data\n");
    for (const bool staging : {false, true}) {
        ServiceLimits limits;
        if (staging) limits.bulk_import_staging_bytes = 1;
        else limits.bulk_import_retained_bytes = 1;
        MappingService service(fixture.roots, limits);
        const auto opened = service.open_project(fixture.project_path, fixture.image_path);
        const auto draft = service.begin_draft(opened.snapshot.handle);
        const auto plan = service.preview_names_list(draft.handle, draft.generation, list);
        for (unsigned attempt = 0; attempt != 2; ++attempt) {
            refuses([&] { (void)service.apply_names_list(draft.handle, draft.generation, list, plan.digest, "Refused names"); }, ServiceErrorCode::LimitExceeded);
            same_draft(draft, service.draft_info(draft.handle));
        }
        require(load_project_snapshot(fixture.project_path).project().digest == opened.snapshot.digest, "Bulk admission changed saved metadata");
    }
    MappingService service(fixture.roots);
    const auto opened = service.open_project(fixture.project_path, fixture.image_path);
    const auto draft = service.begin_draft(opened.snapshot.handle);
    const auto plan = service.preview_names_list(draft.handle, draft.generation, list);
    std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
    bool observed = false, cancelled = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "editor-callback" && progress.completed == 1) { observed = true; stop.request_stop(); }
    };
    try { (void)service.apply_names_list(draft.handle, draft.generation, list, plan.digest, "Cancelled names", false, &control); }
    catch (const TaskCancelled&) { cancelled = true; }
    require(observed && cancelled, "Names-list adoption cancellation did not reach the private candidate");
    same_draft(draft, service.draft_info(draft.handle));
    const auto applied = service.apply_names_list(draft.handle, draft.generation, list, plan.digest, "Retry names");
    require(applied.operation.changed && applied.draft.undo.size() == 1, "Cancelled bulk adoption leaked its admission or history");
}


struct CreateServiceFixture {
    TemporaryDirectory directory;
    fs::path project=directory.path/"project",image=directory.path/"original.exe",objects=directory.path/"objects";
    ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};
    explicit CreateServiceFixture(std::size_t count=2) {
        using namespace create_module_testing;
        fs::create_directory(objects);
        testing::SyntheticPe pe;pe.imports=false;pe.declare_table=false;auto bytes=pe.build();
        const auto size=static_cast<std::uint32_t>((count*4+511)/512*512);
        bytes.resize(0x800+size);testing::put_section(bytes,2,".data",0x3000,size,0x800,size,0xc0000040);
        testing::put32(bytes,testing::SyntheticPe::optional+56,(0x3000+size+4095)/4096*4096);
        const auto original=parse_pe(bytes);auto p=create_project(original,"Create modules","original.exe");
        p.diff_configuration=with_diff_build_paths(p.diff_configuration,DiffBuildPaths{{},"../objects"});
        for(std::size_t n=0;n<count;++n) {
            const auto name="_value"+std::to_string(n);
            p.symbols.push_back({"value-"+std::to_string(n),name,{},{},Rva{static_cast<std::uint32_t>(0x3000+4*n)},SymbolBinding::External,SymbolKind::Data,4});
            const auto object=create_module_testing::coff({{".data",body({0,0,0,0}),data_flags,{}}},{{name,0,1,external}});
            testing::PdbDiffFixture::write(objects/("object-"+std::to_string(n)+".obj"),object);
        }
        testing::PdbDiffFixture::write(image,bytes);save_project_new(p,project);
    }
};
std::atomic<std::size_t> create_output_reads=0;
struct CreateReadObserver {
    CreateReadObserver(){create_output_reads=0;detail::set_output_read_observer([](auto,const auto&){++create_output_reads;});}
    ~CreateReadObserver(){detail::set_output_read_observer(nullptr);}
};
void service_name_preview_releases_on_edit() {
    using namespace create_module_testing;
    TemporaryDirectory directory;Original original(directory.path);
    const auto objects=directory.path/"objects",project=directory.path/"project",image=directory.path/"original.exe";
    fs::create_directories(objects);auto bytes=your_object(false);
    for(std::size_t i=0;i+2<bytes.size();++i)if(bytes[i]==std::byte{'_'} && bytes[i+1]==std::byte{'g'})bytes[i+1]=std::byte{'z'};
    testing::PdbDiffFixture::write(objects/"unit.obj",bytes);testing::PdbDiffFixture::write(image,original.bytes);save_project_new(original.project,project);
    ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};
    ServiceLimits limits;limits.bulk_import_retained_bytes=1;
    {
        MappingService probe(roots,limits);const auto opened=probe.open_project(project,image);const auto draft=probe.begin_draft(opened.snapshot.handle);
        try {probe.name_proposals(draft.handle,draft.generation,objects);require(false,"Zero-budget probe retained a preview");}
        catch(const ServiceError& error) {
            require(error.code()==ServiceErrorCode::LimitExceeded,"Budget probe failed for another reason");
            const std::string message=error.what();const auto at=message.find("requested=");require(at!=std::string::npos,"Budget receipt omitted its request");
            require(message.find("bulk change raw, facts, model or staging byte limit reached")!=std::string::npos,"Budget receipt does not name a bulk change: "+message);
            limits.bulk_import_retained_bytes=std::stoull(message.substr(at+10));
        }
    }
    MappingService service(roots,limits);const auto opened=service.open_project(project,image);
    const auto first=service.begin_draft(opened.snapshot.handle),second=service.begin_draft(opened.snapshot.handle);
    const auto preview=service.name_proposals(first.handle,first.generation,objects);require(!preview.rows.entries.empty(),"Release fixture has no preview");
    SymbolPatch patch;patch.display_name="Readable function";
    const std::vector<Operation> operations{SymbolOperation{"f",EditMode::Update,patch}};
    service.apply(first.handle,first.generation,operations,"Edit display name");
    require(!service.name_proposals(second.handle,second.generation,objects).rows.entries.empty(),"An edited draft retained the old names preview charge");
}
void service_apply_names_tests() {
    using namespace create_module_testing;
    TemporaryDirectory directory;Original original(directory.path);
    const auto objects=directory.path/"objects",project=directory.path/"project",image=directory.path/"original.exe";
    fs::create_directories(objects);auto bytes=your_object(false);
    for(std::size_t i=0;i+2<bytes.size();++i)if(bytes[i]==std::byte{'_'} && bytes[i+1]==std::byte{'g'})bytes[i+1]=std::byte{'z'};
    testing::PdbDiffFixture::write(objects/"unit.obj",bytes);testing::PdbDiffFixture::write(image,original.bytes);
    save_project_new(original.project,project);
    ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};
    ServiceLimits limits;limits.operations_per_group=1;MappingService service(roots,limits);
    const auto opened=service.open_project(project,image);
    const auto draft=service.begin_draft(opened.snapshot.handle);CreateReadObserver observe;
    const auto preview=service.name_proposals(draft.handle,draft.generation,objects);
    std::vector<std::size_t> selected;
    for(std::size_t i=0;i<preview.rows.entries.size();++i) {
        const auto row=Json::parse(preview.rows.entries[i]);
        if(row.at("proposed")=="_z" || row.at("proposed")=="_zArr")selected.push_back(i);
    }
    require(selected.size()==2,"Service did not propose the rebuilt linkage names");
    create_output_reads=0;const auto paged=service.name_proposals(draft.handle,draft.generation,objects,PageRequest{0,1});
    require(paged.digest==preview.digest && create_output_reads==0,"Paging names read an object");
    const auto applied=service.apply_names(draft.handle,draft.generation,preview.digest,selected,"Apply two names");
    require(applied.operation.changed && applied.draft.undo.size()==1 && create_output_reads==0,"Apply names did not use one bulk change without reads");
    const auto undone=service.undo(draft.handle,applied.draft.generation);
    require(undone.generation>applied.draft.generation && create_output_reads==0,"Undo names reread an object");
    // Someone saves another edit; the bulk change of names cannot move onto it, and the refusal says so plainly.
    const auto again=service.apply_names(draft.handle,undone.generation,
        service.name_proposals(draft.handle,undone.generation,objects).digest,selected,"Apply two names");
    const auto other=service.begin_draft(opened.snapshot.handle);
    SymbolPatch patch;patch.display_name="Readable function";
    const std::vector<Operation> edit{SymbolOperation{"f",EditMode::Update,patch}};
    const auto edited=service.apply(other.handle,other.generation,edit,"Edit display name");
    const auto saved=service.commit(opened.handle,{edited.draft.handle,edited.draft.generation,"names-other-edit","Edit display name"});
    require(saved.status==OperationStatus::Committed,"The other edit was not saved");
    std::string reason;
    try {(void)service.rebase(draft.handle,again.draft.generation);} catch(const ServiceError& error) {reason=error.what();}
    require(reason.find("The mapping changed after this bulk change was prepared. Discard the draft and apply the change again.")!=std::string::npos,
        "Moving a bulk change of names onto a newer mapping was not refused in plain words: "+reason);
}
// Apply names checks switch-storage verification records when it applies, as commit replay does, so a draft never
// takes a change it cannot commit. The name your object proposes lands in the padding between the switch function and
// its table, which the record covers.
void service_apply_names_checks_switch_storage() {
    using namespace create_module_testing;
    TemporaryDirectory directory;
    const auto objects=directory.path/"objects",root=directory.path/"project",image_path=directory.path/"original.exe";
    fs::create_directories(objects);
    auto bytes=testing::lifecycle_switch_bytes();
    // 0x1030 _loader: mov eax,0x401022; ret
    const unsigned char loader[]={0xb8,0x22,0x10,0x40,0x00,0xc3};
    for(unsigned n=0;n<6;++n)bytes[0x230+n]=std::byte{loader[n]};
    const auto image=parse_pe(bytes);
    auto project=testing::lifecycle_proved_switch_project(image);
    project.symbols.push_back({"loader","_loader",{},{},Rva{0x1030},SymbolBinding::External,SymbolKind::Function,6});
    testing::reprove_switch_storage(project,image);
    testing::PdbDiffFixture::write(image_path,bytes);save_project_new(project,root);
    testing::PdbDiffFixture::write(objects/"yours.obj",coff({{".text",body({0xb8,0,0,0,0,0xc3}),text_flags,{{1,1,dir32}}}},
        {{"_loader",0,1,external,function_type},{"_pad",0,0,external,function_type}}));
    ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};
    MappingService service(roots);
    const auto opened=service.open_project(root,image_path);
    const auto draft=service.begin_draft(opened.snapshot.handle);
    const auto preview=service.name_proposals(draft.handle,draft.generation,objects);
    std::vector<std::size_t> selected;
    for(std::size_t i=0;i<preview.rows.entries.size();++i)
        if(Json::parse(preview.rows.entries[i]).at("proposed")=="_pad")selected.push_back(i);
    require(selected.size()==1,"Your object did not propose the name in the switch padding");
    std::string reason;
    try {(void)service.apply_names(draft.handle,draft.generation,preview.digest,selected,"Apply the padding name");}
    catch(const std::exception& error) {reason=error.what();}
    require(reason.find("function-owned-switch-storage-v2: ")!=std::string::npos,
        "Apply names took a name that leaves a switch-storage record stale: "+reason);
    same_draft(draft,service.draft_info(draft.handle));
}
void service_create_modules_tests() {
    CreateServiceFixture f;ServiceLimits limits;limits.operations_per_group=1;
    MappingService service(f.roots,limits);const auto opened=service.open_project(f.project,f.image);
    const auto draft=service.begin_draft(opened.snapshot.handle);CreateReadObserver observe;
    refuses([&]{service.plan_modules_from_objects(draft.handle,draft.generation,f.directory.path);},ServiceErrorCode::InvalidPath);
    refuses([&]{service.plan_modules_from_objects(draft.handle,draft.generation,f.objects,{},PageRequest{0,0});},ServiceErrorCode::InvalidRequest);
    require(create_output_reads==0,"An invalid page collected compiler outputs");
    const auto plan=service.plan_modules_from_objects(draft.handle,draft.generation,f.objects,{},PageRequest{0,2});
    require(diff::create_module_live_plan_bytes()>0,"Preview has no retained plan receipt");
    const auto pairing=diff::image_pairing_selections();
    (void)service.plan_modules_from_objects(draft.handle,draft.generation,f.objects,{},PageRequest{0,2});
    require(diff::image_pairing_selections()==pairing,"Reading preview page zero recomputed the preview");
    require(create_output_reads==2 && Json::parse(plan.counts_json).at("modules")==2 && plan.rows.entries.size()==2 && plan.rows.next_offset==2,"Create module preview did not read each object once or page its changes");
    require(!fs::exists(f.project/".local"/"create-module"),"Service preview wrote an unused results store");
    const auto encoded=rpc::encode(plan);require(encoded.at("counts").at("modules")=="0x2","Create module codec changed its count");
    create_output_reads=0;
    const auto next=service.plan_modules_from_objects(draft.handle,draft.generation,f.objects,{},PageRequest{2,2});
    require(next.digest==plan.digest && create_output_reads==0,"Paging Create module reread objects or changed its digest");
    same_draft(draft,service.draft_info(draft.handle));
    refuses([&]{service.create_modules(draft.handle,draft.generation,std::string(64,'0'),"Wrong plan");},ServiceErrorCode::Conflict);
    std::stop_source stop;NativeTaskControl cancelled;cancelled.stop_token=stop.get_token();bool saw_adoption=false,stopped=false;
    cancelled.progress=[&](const NativeTaskProgress& p){if(p.phase=="editor-callback" && p.completed==1){saw_adoption=true;stop.request_stop();}};
    try{service.create_modules(draft.handle,draft.generation,plan.digest,"Cancelled modules",&cancelled);}catch(const TaskCancelled&){stopped=true;}
    require(saw_adoption && stopped,"Create module cancellation missed private adoption");same_draft(draft,service.draft_info(draft.handle));
    auto applied=service.create_modules(draft.handle,draft.generation,plan.digest,"Create two modules");
    require(applied.operation.changed && applied.draft.undo.size()==1 && applied.draft.generation==draft.generation+1 && create_output_reads==0,"Create module did not adopt once without compiler reads");
    require(diff::create_module_live_plan_bytes()==0,"Apply retained its preview plan");
    const auto again=service.plan_modules_from_objects(applied.draft.handle,applied.draft.generation,f.objects);
    require(Json::parse(again.counts_json).at("symbols")==0 && create_output_reads==0,"Mapping-only refresh reread objects or proposed existing symbols");
    const auto repeated=service.create_modules(applied.draft.handle,applied.draft.generation,again.digest,"Already created");
    require(!repeated.operation.changed && repeated.draft.generation==applied.draft.generation,"Repeated Create module is not a no-op");
    require(diff::create_module_live_plan_bytes()==0,"A no-op Apply retained its preview plan");
    require(service.check(applied.draft.handle,applied.draft.generation).empty(),"Created modules failed Check");
    auto undone=service.undo(applied.draft.handle,applied.draft.generation);
    require(!undone.dirty && service.read(undone.handle,undone.generation).project().modules.empty(),"Bulk undo left modules behind");
    auto redone=service.redo(undone.handle,undone.generation);
    const auto committed=service.commit(opened.handle,{redone.handle,redone.generation,"create-modules-save","Save modules"});
    require(committed.status==OperationStatus::Committed && create_output_reads==0,"Bulk Create module did not commit without compiler reads");
    service.close_project(opened.handle);
    const auto reopened=service.open_project(f.project,f.image);
    require(service.get_saved_snapshot(reopened.snapshot.handle).project().modules.size()==2,"Saved modules did not reopen");
    const auto stale_draft=service.begin_draft(reopened.snapshot.handle);
    const auto current_plan=service.plan_modules_from_objects(stale_draft.handle,stale_draft.generation,f.objects);
    fs::rename(f.objects/"object-0.obj",f.objects/"moved.obj");
    const auto moved=service.create_modules(stale_draft.handle,stale_draft.generation,current_plan.digest,"Moved object");
    require(!moved.operation.changed,"A moved object was not left alone");same_draft(stale_draft,service.draft_info(stale_draft.handle));
    fs::rename(f.objects/"moved.obj",f.objects/"object-0.obj");
    const auto changed=f.objects/"object-0.obj";fs::last_write_time(changed,fs::last_write_time(changed)+std::chrono::seconds(2));
    create_output_reads=0;
    const auto refreshed=service.plan_modules_from_objects(stale_draft.handle,stale_draft.generation,f.objects);
    require(create_output_reads==1,"A fresh preview did not reread just the changed object after refusal");
    require(!service.create_modules(stale_draft.handle,stale_draft.generation,refreshed.digest,"Refreshed objects").operation.changed,"A refreshed existing module was not a no-op");
    CreateServiceFixture limited_fixture;ServiceLimits tiny;tiny.bulk_import_staging_bytes=1;MappingService limited(limited_fixture.roots,tiny);
    const auto tiny_project=limited.open_project(limited_fixture.project,limited_fixture.image);const auto tiny_draft=limited.begin_draft(tiny_project.snapshot.handle);
    refuses([&]{limited.plan_modules_from_objects(tiny_draft.handle,tiny_draft.generation,limited_fixture.objects);},ServiceErrorCode::LimitExceeded);
    same_draft(tiny_draft,limited.draft_info(tiny_draft.handle));
    const auto disposable=service.begin_draft(reopened.snapshot.handle);
    (void)service.plan_modules_from_objects(disposable.handle,disposable.generation,f.objects);
    require(diff::create_module_live_plan_bytes()>0,"Discard test has no retained preview");
    service.discard(disposable.handle,disposable.generation);
    require(diff::create_module_live_plan_bytes()==0,"Discard retained its preview plan");
    auto closing=service.begin_draft(reopened.snapshot.handle);
    SymbolPatch renamed;renamed.name="_renamed";const std::vector<Operation> rename_operations{SymbolOperation{"value-0",EditMode::Update,renamed}};
    closing=service.apply(closing.handle,closing.generation,rename_operations,"Rename before preview").draft;
    (void)service.plan_modules_from_objects(closing.handle,closing.generation,f.objects);
    require(diff::create_module_live_plan_bytes()>0,"Close test has no retained preview");
    require(service.commit(reopened.handle,{closing.handle,closing.generation,"close-preview","Save without creating"}).status==OperationStatus::Committed,"Draft did not close through commit");
    require(diff::create_module_live_plan_bytes()==0,"Closing a draft retained its preview plan");
}
void service_create_module_reuses_comparison()
{
    CreateServiceFixture fixture;
    MappingService service(fixture.roots, {});
    const auto project = service.open_project(fixture.project, fixture.image);
    const auto draft = service.begin_draft(project.snapshot.handle);
    const std::array<std::string,1> scope{"object-0.obj"};
    CreateReadObserver observe;
    service.plan_modules_from_objects(draft.handle, draft.generation, fixture.objects, scope);

    std::size_t before_comparisons = 0, after_comparisons = 0;
    bool in_trial = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "create-module-score-start") in_trial = true;
        if (progress.phase == "image-comparison-ready") {
            if (in_trial) ++after_comparisons;
            else ++before_comparisons;
        }
    };
    create_output_reads = 0;
    const auto bulk = service.plan_modules_from_objects(draft.handle, draft.generation, fixture.objects, {}, {}, &control);
    require(before_comparisons == 0 && after_comparisons == 1 && create_output_reads == 0 &&
            Json::parse(bulk.counts_json).at("symbols") == 2,
            "The bulk preview rebuilt the current before comparison");

    using namespace create_module_testing;
    testing::PdbDiffFixture::write(fixture.objects / "new.obj",
        coff({{".data", body({0,0,0,0}), data_flags, {}}}, {{"_v0",0,1,external}}));
    before_comparisons = 0;
    in_trial = false;
    create_output_reads = 0;
    const auto refreshed = service.plan_modules_from_objects(draft.handle, draft.generation, fixture.objects, {}, {}, &control);
    require(before_comparisons == 1 && create_output_reads == 1 && refreshed.digest != bulk.digest,
            "The bulk preview missed a new object in the folder");

    const auto resized = fixture.objects / "object-1.obj";
    const auto old_size = fs::file_size(resized);
    const auto old_time = fs::last_write_time(resized);
    testing::PdbDiffFixture::write(resized,
        coff({{".data", body({1,0,0,0,0,0,0,0}), data_flags, {}}}, {{"_v1",0,1,external}}));
    fs::last_write_time(resized, old_time);
    require(fs::file_size(resized) != old_size, "The replacement object must have a different file size");
    before_comparisons = 0;
    in_trial = false;
    create_output_reads = 0;
    const auto size_refreshed = service.plan_modules_from_objects(draft.handle, draft.generation, fixture.objects, {}, {}, &control);
    require(before_comparisons == 1 && create_output_reads == 1 && size_refreshed.digest != refreshed.digest,
            "The bulk preview did not recapture just the resized object");
    same_draft(draft, service.draft_info(draft.handle));
}
void service_create_module_invalid_ticks()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    original.put(0x1000, {0xeb, 0x0e});
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    const auto text = body({0xeb,0x0e,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x33,0xc0,0xc3});
    testing::PdbDiffFixture::write(objects / "edge.obj", coff({{".text", text, text_flags, {}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = original.save("review");
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto saved = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(saved.snapshot.handle);
    const auto plan = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    require(Json::parse(plan.counts_json).at("symbols") == 1, "The layout hazard did not leave the other function selectable");
    const std::array<std::pair<std::vector<StableId>, std::string_view>, 2> invalid{{
        {{"f"}, "unavailable"}, {{"g", "g"}, "only once"}
    }};
    for (const auto& [ticks, reason] : invalid) {
        try {
            service.create_modules(draft.handle, draft.generation, plan.digest, "Invalid selection", nullptr, ticks);
            require(false, "The service applied invalid ticks");
        } catch (const ServiceError& error) {
            require(error.code() == ServiceErrorCode::Conflict && std::string_view(error.what()).find(reason) != std::string_view::npos,
                    "The service did not explain the invalid tick");
        }
        same_draft(draft, service.draft_info(draft.handle));
        require(service.read(draft.handle, draft.generation).project().modules.empty(), "Invalid ticks changed the mapping");
    }
}
void service_create_module_fallthrough_ticks()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    original.put(0x1000, {0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40});
    original.symbol("f").size = 16;
    original.symbol("g").size = 3;
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = original.save("review");
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    Bytes text;
    text.resize(16, std::byte{0x40});
    for (const auto value : {0x33, 0xc0, 0xc3}) text.u(value, 1);
    testing::PdbDiffFixture::write(objects / "fallthrough.obj", coff({{".text", text, text_flags, {}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto project = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(project.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    const auto counts = Json::parse(preview.counts_json);
    require(counts.at("symbols") == 2 && counts.at("allocations") == 1, "The service did not offer adjacent functions together");
    const std::vector<StableId> alone{"f"};
    try {
        service.create_modules(draft.handle, draft.generation, preview.digest, "Add only the predecessor", nullptr, alone);
        require(false, "The service created a fall-through between allocations");
    } catch (const ServiceError& error) {
        require(error.code() == ServiceErrorCode::Conflict &&
                std::string_view(error.what()).find("fallthrough.obj: _f can only be added together with _g") != std::string_view::npos,
                "The service did not explain the unsafe selection");
    }
    same_draft(draft, service.draft_info(draft.handle));
    require(service.read(draft.handle, draft.generation).project().modules.empty(), "A refused fall-through changed the mapping");
}
void service_create_module_new_score_drop()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    original.symbol("after").binding = SymbolBinding::Local;
    original.symbol("t").size = 4;
    original.put_word(0x3000, original.base() + 0x3048);
    original.put_word(0x3004, original.base() + 0x3020);
    const auto original_image = parse_pe(original.bytes);
    original.project.image.sha256 = original_image.sha256();
    DiffPreferences preferences;
    preferences.relax_externals = false;
    original.project.diff_configuration = with_diff_preferences(original.project.diff_configuration, preferences);
    const auto root = original.save("review");
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    Bytes data;
    for (const auto value : {0, 0, 0x30, 0x40, 1, 0x77}) data.u(value, 4);
    // The first reference is undefined even though this input offers a
    // definition of the same name. The second names a defined data symbol.
    testing::PdbDiffFixture::write(objects / "values.obj", coff({{".data", data, data_flags, {{0,3,dir32},{4,1,dir32}}}},
        {{"_gArr",0,1,external},{"_t",16,1,external},{"_after",20,1,static_symbol},{"_after",0,0,external}}));
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto project = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(project.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    bool shown_safe = false;
    // The default ticks _gArr, _t and _after. _after is added to the same module, so _gArr's pointer to it is stored,
    // and the row says so. Nothing is left as a number.
    std::map<std::string, Json> review;
    for (const auto& entry : preview.rows.entries) {
        const auto row = Json::parse(entry);
        require(row.value("kind", std::string{}) != "left-as-number", "The default preview left a pointer as a number");
        if (row.value("kind", std::string{}) == "review-symbol") review[row.at("symbol").get<std::string>()] = row;
        if (row.value("symbol", std::string{}) == "gArr")
            shown_safe = row.at("ticked") == true && row.at("score_drops") == false;
    }
    require(shown_safe, "The original data row was not offered without a score drop");
    require(review.size() == 3 && review.at("t").at("ticked") == true && review.at("after").at("ticked") == true &&
                review.at("after").at("score_drops") == false && !review.at("gArr").contains("left_as_numbers_count") &&
                review.at("gArr").at("reason") == "" &&
                review.at("gArr").at("note") == "The pointer at +0 points to _after, a static in this object. It is stored only if _after is added too.",
            "The default preview does not tick every row and store the pointer to _after");
    const auto counts = Json::parse(preview.counts_json);
    require(counts.at("relocations") == 2 && counts.at("symbols") == 3 && !counts.contains("left_as_numbers"),
            "The default preview does not store both of _gArr's pointers");
    const std::vector<StableId> ticks{"gArr", "after"};
    CreateReadObserver observe;
    try {
        service.create_modules(draft.handle, draft.generation, preview.digest, "Try a lower match", nullptr, ticks);
        require(false, "The service applied a newly lower match");
    } catch (const ServiceError& error) {
        const std::string_view message = error.what();
        require(error.code() == ServiceErrorCode::Conflict && message.find("values.obj: _gArr.") != message.npos &&
                message.find("This symbol's match would be lower.") != message.npos,
                "The service did not explain which match would be lower");
    }
    same_draft(draft, service.draft_info(draft.handle));
    {
        const auto read = service.read(draft.handle, draft.generation);
        require(read.project().modules.empty() && read.project().contributions.empty() && create_output_reads == 0,
                "A refused score drop changed the mapping or read a compiler output");
    }

    // The default applies: the pointer at 0x3000 is a relocation to _after, which the same new module owns, so
    // Check finds no relocation to a static outside its module.
    const auto applied = service.create_modules(draft.handle, draft.generation, preview.digest, "Apply the default");
    require(applied.operation.changed && create_output_reads == 0, "The default preview did not apply");
    const auto created = service.read(applied.draft.handle, applied.draft.generation);
    const auto& made = created.project();
    const auto pointer = std::ranges::find(made.references, Rva{0x3000}, &ProjectReference::source);
    const auto after = std::ranges::find(made.symbols, "after", &ProjectSymbol::id);
    const auto owner = [&](std::string_view contribution) {
        return std::ranges::find(made.contributions, contribution, &Contribution::id)->module_id;
    };
    require(pointer != made.references.end() && pointer->target_id == "after" && after != made.symbols.end() &&
                !after->contribution_id.empty() && owner(after->contribution_id) == owner(pointer->contribution_id),
            "The pointer to _after was not stored inside one module");
    const auto diagnostics = check_project(made, {}, &original_image);
    require(std::ranges::none_of(diagnostics, [](const Diagnostic& d) { return d.code == "external-local-symbol"; }),
            "The default stored a relocation to a static outside its module");
}
// _gArr+0 points at the object's own static _after. With both ticked the pointer is stored; leaving _after out
// would leave it as a number and lower _gArr's match, which the preview did not show.
void service_create_module_static_left_out_is_newly_lower()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    original.symbol("after").binding = SymbolBinding::Local;
    original.put_word(0x3000, original.base() + 0x3048);
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = original.save("review");
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    Bytes data;
    for (const auto value : {0, 0x20, 0x30, 0x40, 0x77}) data.u(value, 4);
    testing::PdbDiffFixture::write(objects / "values.obj", coff({{".data", data, data_flags, {{0,1,dir32}}}},
        {{"_gArr",0,1,external},{"_after",16,1,static_symbol}}));
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto project = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(project.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    bool stored = false, after = false;
    for (const auto& entry : preview.rows.entries) {
        const auto row = Json::parse(entry);
        if (row.value("kind", std::string{}) == "review-symbol" && row.value("symbol", std::string{}) == "gArr")
            stored = row.at("ticked") == true && !row.contains("left_as_numbers_count") &&
                row.value("note", std::string{}).find("It is stored only if _after is added too.") != std::string::npos;
        if (row.value("kind", std::string{}) == "review-symbol" && row.value("symbol", std::string{}) == "after")
            after = row.at("ticked") == true;
    }
    require(stored && after && Json::parse(preview.counts_json).at("relocations") == 1,
            "The default preview did not store the pointer to the ticked static");
    const std::vector<StableId> ticks{"gArr"};
    CreateReadObserver observe;
    try {
        service.create_modules(draft.handle, draft.generation, preview.digest, "Leave the static out", nullptr, ticks);
        require(false, "The service left a static out without refusing the lower match");
    } catch (const ServiceError& error) {
        const std::string_view message = error.what();
        require(error.code() == ServiceErrorCode::Conflict && message.find("values.obj: _gArr.") != message.npos &&
                message.find("This symbol's match would be lower.") != message.npos,
                "The service did not explain which match would be lower");
    }
    same_draft(draft, service.draft_info(draft.handle));
    const auto read = service.read(draft.handle, draft.generation);
    require(read.project().modules.empty() && read.project().references.empty() && create_output_reads == 0,
            "A refused selection changed the mapping or read a compiler output");
}
// Module tables already owns two tables of two pointers with no relocations in them. Three of your pointers agree
// with the original; _tableB+4 points to _h in the original and to _g in your object.
void service_create_module_numbers_and_proofs()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    const auto base = original.base();
    original.put_word(0x3080, base + 0x1000);
    original.put_word(0x3084, base + 0x1010);
    original.put_word(0x3090, base + 0x1000);
    original.put_word(0x3094, base + 0x1020);
    original.data("ta", "_tableA", 0x3080, 8);
    original.data("tb", "_tableB", 0x3090, 8);
    auto& p = original.project;
    const auto section = p.sections.back().id;
    p.modules.push_back({"tables", "tables", "tables.obj"});
    p.contributions.push_back({"ta-bytes", "tables", section, Rva{0x3080}, 8, SectionKind::Data, 1});
    p.contributions.push_back({"tb-bytes", "tables", section, Rva{0x3090}, 8, SectionKind::Data, 1});
    original.symbol("ta").contribution_id = "ta-bytes";
    original.symbol("tb").contribution_id = "tb-bytes";
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = original.save("review");
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    testing::PdbDiffFixture::write(objects / "tables.obj",
        coff({{".data", body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}), data_flags, {{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}}}},
             {{"_tableA",0,1,external},{"_tableB",8,1,external},{"_f",0,0,external},{"_g",0,0,external}}));
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto project = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(project.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    std::map<std::pair<std::string, std::uint32_t>, Json> relocations;
    std::size_t numbers = 0;
    bool counted = false;
    for (const auto& entry : preview.rows.entries) {
        const auto row = Json::parse(entry);
        const auto kind = row.value("kind", std::string{});
        if (kind == "left-as-number")
            numbers += row.at("symbol") == "tb" && row.at("offset") == 4 && row.at("code") == "disagrees";
        if (kind == "review-relocation")
            relocations[{row.at("symbol").get<std::string>(), row.at("offset").get<std::uint32_t>()}] = row;
        if (kind == "review-symbol" && row.at("symbol") == "tb")
            counted = row.at("relocations_count") == 1 && row.at("left_as_numbers_count") == 1 && !row.contains("relocations");
    }
    require(numbers == 1 && counted && relocations.size() == 3 && relocations.contains({"tb", 0}) &&
                relocations.at({"tb", 0}).at("change") == "add" && relocations.at({"tb", 0}).at("ticked") == true,
            "The preview rows do not list the pointer left as a number and the proven relocations");
    const auto counts = Json::parse(preview.counts_json);
    require(counts.at("relocations") == 3 && counts.at("left_as_numbers") == 1 && counts.at("symbols") == 0 &&
                counts.at("modules") == 0 && !counts.contains("relocations_changed") &&
                !counts.contains("relocations_in_mapping") && !counts.contains("relocations_not_agreeing"),
            "The counts must list only what is not zero");
    const std::vector<StableId> ticks{relocations.at({"tb", 0}).at("id").get<std::string>()};
    CreateReadObserver observe;
    const auto applied = service.create_modules(draft.handle, draft.generation, preview.digest, "Add one relocation", nullptr, ticks);
    require(applied.operation.changed && applied.draft.undo.size() == 1 && create_output_reads == 0,
            "A relocation-only selection was not applied as one change without reads");
    require(Json::parse(applied.counts_json).at("relocations") == 1, "The applied counts are wrong");
    {
        // The draft stays locked while the read lasts.
        const auto read = service.read(applied.draft.handle, applied.draft.generation);
        const auto& made = read.project();
        require(made.references.size() == 1 && made.references.front().source == Rva{0x3090} && made.references.front().target_id == "f" &&
                    made.references.front().contribution_id == "tb-bytes" && made.modules.size() == 1,
                "The service did not store the one ticked relocation");
    }
    require(service.check(applied.draft.handle, applied.draft.generation).empty(), "The added relocation does not pass Check");
}
// Module tables owns only _tableA. One tick list takes _tableB's symbol ID and the ID of one of _tableA's relocation
// rows.
// Without ticks, an object whose rows all start unticked gets no module, and the result says so.
void service_create_module_adds_no_empty_module()
{
    using namespace create_module_testing;
    CreateServiceFixture fixture;
    const auto broken = fixture.objects / "broken.obj";
    std::ofstream(broken, std::ios::binary) << "L\x01";
    fs::last_write_time(broken, fs::last_write_time(broken) - std::chrono::minutes(1));
    MappingService service(fixture.roots, {});
    const auto project = service.open_project(fixture.project, fixture.image);
    const auto draft = service.begin_draft(project.snapshot.handle);
    const std::array<std::string, 1> scope{"object-0.obj"};
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, fixture.objects, scope);
    require(Json::parse(preview.counts_json).at("modules") == 1 && Json::parse(preview.counts_json).at("symbols") == 0,
            "The preview does not offer the module, or ticks a row that broken.obj can own");
    const auto plain = service.create_modules(draft.handle, draft.generation, preview.digest, "Add nothing");
    require(!plain.operation.changed && plain.draft.undo.empty() && Json::parse(plain.counts_json).at("modules") == 0,
            "An empty module was added");
    require(plain.left_alone_count == 1 && Json::parse(plain.left_alone.at(0)).at("code") == "nothing-ticked",
            "The result does not say why nothing was added");
}
void service_create_module_mixed_ticks()
{
    using namespace create_module_testing;
    TemporaryDirectory directory;
    Original original(directory.path);
    const auto base = original.base();
    original.put_word(0x3080, base + 0x1000);
    original.put_word(0x3084, base + 0x1010);
    original.put_word(0x3090, base + 0x1000);
    original.put_word(0x3094, base + 0x1010);
    original.data("ta", "_tableA", 0x3080, 8);
    original.data("tb", "_tableB", 0x3090, 8);
    auto& p = original.project;
    p.modules.push_back({"tables", "tables", "tables.obj"});
    p.contributions.push_back({"ta-bytes", "tables", p.sections.back().id, Rva{0x3080}, 8, SectionKind::Data, 1});
    original.symbol("ta").contribution_id = "ta-bytes";
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = original.save("mixed");
    const auto objects = directory.path / "objects";
    fs::create_directories(objects);
    testing::PdbDiffFixture::write(objects / "tables.obj",
        coff({{".data", body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}), data_flags, {{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}}}},
             {{"_tableA",0,1,external},{"_tableB",8,1,external},{"_f",0,0,external},{"_g",0,0,external}}));
    MappingService service(ServiceRoots{{directory.path},{directory.path},{directory.path},{objects}}, {});
    const auto project = service.open_project(root / "project", root / "original.exe");
    const auto draft = service.begin_draft(project.snapshot.handle);
    const auto preview = service.plan_modules_from_objects(draft.handle, draft.generation, objects);
    std::string relocation;
    bool symbol = false;
    for (const auto& entry : preview.rows.entries) {
        const auto row = Json::parse(entry);
        const auto kind = row.value("kind", std::string{});
        if (kind == "review-relocation" && row.at("symbol") == "ta" && row.at("offset") == 4) relocation = row.at("id").get<std::string>();
        if (kind == "review-symbol" && row.at("symbol") == "tb") symbol = row.at("selectable") == true;
    }
    require(symbol && !relocation.empty(), "The preview does not offer _tableB and _tableA's relocation rows");
    const std::vector<StableId> ticks{"tb", relocation};
    CreateReadObserver observe;
    const auto applied = service.create_modules(draft.handle, draft.generation, preview.digest, "Add both kinds", nullptr, ticks);
    require(applied.operation.changed && applied.draft.undo.size() == 1 && create_output_reads == 0,
            "The mixed selection was not applied as one change without reads");
    const auto counts = Json::parse(applied.counts_json);
    require(counts.at("symbols") == 1 && counts.at("relocations") == 3, "The applied counts are wrong");
    {
        const auto read = service.read(applied.draft.handle, applied.draft.generation);
        const auto& made = read.project();
        std::set<std::uint32_t> sources;
        for (const auto& reference : made.references) sources.insert(reference.source.value);
        require(sources == std::set<std::uint32_t>{0x3084, 0x3090, 0x3094} &&
                    !std::ranges::find(made.symbols, "tb", &ProjectSymbol::id)->contribution_id.empty(),
                "The service stored the wrong records for the mixed selection");
    }
    require(service.check(applied.draft.handle, applied.draft.generation).empty(), "The mixed selection does not pass Check");
}
void synthetic_directory_link(const fs::path& link,const fs::path& target) {
#ifdef _WIN32
    fs::create_directory(link);
    const auto absolute=fs::absolute(target).native();const auto substitute=L"\\??\\"+absolute;
    const auto sub_bytes=static_cast<std::uint16_t>(substitute.size()*sizeof(wchar_t));
    const auto print_bytes=static_cast<std::uint16_t>(absolute.size()*sizeof(wchar_t));
    const auto length=static_cast<std::uint16_t>(8+sub_bytes+sizeof(wchar_t)+print_bytes+sizeof(wchar_t));
    std::vector<std::byte> bytes(8+length);
    const auto word=[&](std::size_t offset,std::uint16_t value){std::memcpy(bytes.data()+offset,&value,sizeof(value));};
    const DWORD tag=IO_REPARSE_TAG_MOUNT_POINT;std::memcpy(bytes.data(),&tag,sizeof(tag));
    word(4,length);word(8,0);word(10,sub_bytes);word(12,static_cast<std::uint16_t>(sub_bytes+sizeof(wchar_t)));word(14,print_bytes);
    std::memcpy(bytes.data()+16,substitute.data(),sub_bytes);std::memcpy(bytes.data()+16+sub_bytes+sizeof(wchar_t),absolute.data(),print_bytes);
    const auto handle=CreateFileW(link.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    require(handle!=INVALID_HANDLE_VALUE,"Cannot open synthetic directory link");DWORD returned=0;
    const auto created=DeviceIoControl(handle,FSCTL_SET_REPARSE_POINT,bytes.data(),static_cast<DWORD>(bytes.size()),nullptr,0,&returned,nullptr);CloseHandle(handle);
    require(created!=FALSE,"Cannot create synthetic directory junction");
#else
    fs::create_directory_symlink(target,link);
#endif
}
void service_settings_path_guards(bool library) {
    using namespace create_module_testing;
    {
        TemporaryDirectory directory;Original original(directory.path);
        const auto objects=directory.path/"objects",project=directory.path/"project",image=directory.path/"original.exe";
        fs::create_directory(objects);
        original.project.modules.push_back({"existing","Existing","logical.obj","modules/existing.toml"});
        original.project.diff_configuration=parse_diff_configuration({{"diff.toml",library?"library_paths=['../outside.lib']\n":"[objects.logical]\npath='../outside.obj'\n"}});
        testing::PdbDiffFixture::write(directory.path/"outside.obj",your_object(false));
        testing::PdbDiffFixture::write(image,original.bytes);save_project_new(original.project,project);
        ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};
        MappingService service(roots);const auto opened=service.open_project(project,image);const auto draft=service.begin_draft(opened.snapshot.handle);
        CreateReadObserver observe;
        refuses([&]{service.plan_modules_from_objects(draft.handle,draft.generation,objects);},ServiceErrorCode::InvalidPath);
        refuses([&]{service.name_proposals(draft.handle,draft.generation,objects);},ServiceErrorCode::InvalidPath);
        require(create_output_reads==0,"Rejected settings paths read compiler outputs");
    }
    if(library) {
        TemporaryDirectory directory;Original original(directory.path);
        const auto objects=directory.path/"objects",project=directory.path/"project",image=directory.path/"original.exe";
        fs::create_directory(objects);testing::PdbDiffFixture::write(objects/"selected.obj",your_object(false));
        original.project.diff_configuration=parse_diff_configuration({{"diff.toml","library_paths=['../objects/missing.lib']\n"}});
        testing::PdbDiffFixture::write(image,original.bytes);save_project_new(original.project,project);
        ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};MappingService service(roots);
        const auto opened=service.open_project(project,image);const auto draft=service.begin_draft(opened.snapshot.handle);
        const auto plan=service.plan_modules_from_objects(draft.handle,draft.generation,objects);
        const auto names=service.name_proposals(draft.handle,draft.generation,objects);
        require(plan.digest.size()==64 && names.digest.size()==64,"A missing library inside allowed roots must retain both valid comparison plans");
    }
    if(library) {
        TemporaryDirectory directory;Original original(directory.path);
        const auto objects=directory.path/"objects",project=directory.path/"project",image=directory.path/"original.exe",outside=directory.path/"elsewhere";
        fs::create_directories(objects/"vendor");fs::create_directory(outside);
        {std::ofstream archive(outside/"outside.lib",std::ios::binary);archive<<"!<arch>\n";}
        synthetic_directory_link(objects/"vendor/link",outside);
        original.project.diff_configuration=parse_diff_configuration({{"diff.toml","library_paths=['../objects/vendor']\n"}});
        testing::PdbDiffFixture::write(image,original.bytes);save_project_new(original.project,project);
        ServiceRoots roots{{directory.path},{directory.path},{directory.path},{objects}};MappingService service(roots);
        const auto opened=service.open_project(project,image);const auto draft=service.begin_draft(opened.snapshot.handle);CreateReadObserver observe;
        refuses([&]{service.plan_modules_from_objects(draft.handle,draft.generation,objects);},ServiceErrorCode::InvalidPath);
        refuses([&]{service.name_proposals(draft.handle,draft.generation,objects);},ServiceErrorCode::InvalidPath);
        require(create_output_reads==0,"A linked library folder must be refused with exactly zero compiler-output reads");
    }

}
void service_created_allocation_rpc_move() {
    CreateServiceFixture f;auto base=load_project_snapshot(f.project);ProjectEditor setup(base);
    setup.apply("Remove original size",[](Project& p){p.symbols.front().size.reset();});
    commit_project_changes(base,setup.prepare_save("Unknown original size"));
    MappingService service(f.roots);const auto opened=service.open_project(f.project,f.image);auto draft=service.begin_draft(opened.snapshot.handle);
    const auto plan=service.plan_modules_from_objects(draft.handle,draft.generation,f.objects);
    draft=service.create_modules(draft.handle,draft.generation,plan.digest,"Create modules").draft;
    StableId allocation,module;
    {auto read=service.read(draft.handle,draft.generation);allocation=read.project().contributions.front().id;module=read.project().modules.back().id;
        require(read.project().contributions.front().provenance.ends_with(":size-from-object"),"RPC fixture did not exercise a Borrowed allocation");}
    const auto operation=rpc::decode_operation(Json{{"op","contribution"},{"id",allocation},{"module",module}},setup.draft().image);
    const std::vector<Operation> ops{operation};draft=service.apply(draft.handle,draft.generation,ops,"Move created allocation").draft;
    draft=service.undo(draft.handle,draft.generation);(void)service.preview(draft.handle,draft.generation,"Undo move");
    draft=service.redo(draft.handle,draft.generation);(void)service.preview(draft.handle,draft.generation,"Redo move");
    const auto committed=service.commit(opened.handle,{draft.handle,draft.generation,"rpc-created-move","Save moved allocation"});
    require(committed.status==OperationStatus::Committed,"RPC allocation move did not save");
    const auto reopened=load_project_snapshot(f.project);require(record(reopened.project().contributions,allocation).module_id==module,"RPC allocation move did not reopen");
}
void service_create_modules_scale() {
    CreateServiceFixture f(30000);ServiceLimits limits;limits.operations_per_group=1;MappingService service(f.roots,limits);
    const auto opened=service.open_project(f.project,f.image);const auto draft=service.begin_draft(opened.snapshot.handle);
    CreateReadObserver observe;const auto start=std::chrono::steady_clock::now();
    const auto plan=service.plan_modules_from_objects(draft.handle,draft.generation,f.objects,{},PageRequest{0,1});
    const auto planned=std::chrono::steady_clock::now();require(Json::parse(plan.counts_json).at("modules")==30000,"Service capped the Create module call");
    require(create_output_reads==30000,"Service preview reread an object");create_output_reads=0;
    const auto applied=service.create_modules(draft.handle,draft.generation,plan.digest,"Create 30000 modules");
    const auto finished=std::chrono::steady_clock::now();
    require(applied.operation.changed && applied.draft.undo.size()==1 && create_output_reads==0,"Service split the 30k call or reread objects during apply");
    {auto read=service.read(applied.draft.handle,applied.draft.generation);require(read.project().modules.size()==30000 && read.project().contributions.size()==30000,"Service omitted modules from the 30k call");}
    const auto undone=service.undo(applied.draft.handle,applied.draft.generation);
    require(!undone.dirty,"Service 30k undo did not restore the mapping");
    std::cout<<Json{{"objects",30000},{"preview_ms",std::chrono::duration<double,std::milli>(planned-start).count()},
        {"apply_ms",std::chrono::duration<double,std::milli>(finished-planned).count()}, {"preview_reads",30000},{"apply_reads",create_output_reads.load()},
        {"undo_steps",1},{"preview_rows",plan.rows.total},{"operations_per_group",1},{"bulk_facts_bytes",limits.bulk_import_facts_bytes},
        {"bulk_retained_bytes",limits.bulk_import_retained_bytes},{"bulk_staging_bytes",limits.bulk_import_staging_bytes}}.dump(2)<<'\n';
}

int main(int argc, char** argv)
{
    try {
        if(argc==2 && std::string_view(argv[1])=="--settings-object-path-guards") {service_settings_path_guards(false);return 0;}
        if(argc==2 && std::string_view(argv[1])=="--settings-library-path-guards") {service_settings_path_guards(true);return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-tests") {service_name_preview_releases_on_edit();service_apply_names_tests();service_apply_names_checks_switch_storage();service_create_modules_tests();service_create_module_adds_no_empty_module();service_created_allocation_rpc_move();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-scale") {service_create_modules_scale();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-invalid-ticks") {service_create_module_invalid_ticks();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-fallthrough-ticks") {service_create_module_fallthrough_ticks();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-new-score-drop") {service_create_module_new_score_drop();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-static-left-out-is-newly-lower") {service_create_module_static_left_out_is_newly_lower();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-numbers-and-proofs") {service_create_module_numbers_and_proofs();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-mixed-ticks") {service_create_module_mixed_ticks();return 0;}
        if(argc==2 && std::string_view(argv[1])=="--create-module-reuses-comparison") {service_create_module_reuses_comparison();return 0;}
        if (argc == 2 && std::string_view(argv[1]) == "--operation-ids-tests") { compact_operation_ids(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--alias-tests") {
            relocation_alias_conflicts(); relocation_aliases_in_drafts(); compact_alias_operation_ids(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--common-tests") {
            common_allocation_conflicts(); common_allocations_in_drafts(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--legacy-journal-tests") { names_list_journal_reads_back(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--names-list-tests") {
            names_list_bulk_group(); names_list_needs_confirmation(); names_list_journal_reads_back(); names_list_budgets_and_cancelled_adoption(); return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--source-preview-owned")
            return source_preview_owned(argv[2], argv[3], argv[4]);
        if (argc == 5 && std::string_view(argv[1]) == "--storage-preview-owned")
            return source_preview_owned(argv[2], argv[3], argv[4], true);
        if (argc == 5 && std::string_view(argv[1]) == "--private-switch-prefix")
            return private_real_switch_reproof(argv[2], argv[3], argv[4], true);
        if (argc == 5 && std::string_view(argv[1]) == "--private-switch-reproof")
            return private_real_switch_reproof(argv[2], argv[3], argv[4]);
        if (argc == 5 && std::string_view(argv[1]) == "--private-switch-preview")
            return private_real_switch_preview(argv[2], argv[3], argv[4]);
        if (argc == 2 && std::string_view(argv[1]) == "--reuse-boundaries") { proof_reuse_uncached_boundaries(); return 0; }
        if (argc == 3 && std::string_view(argv[1]) == "--reproof-export") { switch_v2_reproof_transaction(argv[2]); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ordinary-reproof-scale-tests") { ordinary_mixed_reproof_transaction(true); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ordinary-reproof-tests") { ordinary_mixed_reproof_transaction(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--mixed-reproof-tests") { mixed_switch_reproof_transaction(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--reproof-tests") { switch_v2_reproof_transaction(); switch_v2_final_fold_state(); switch_v2_cold_apply_parity(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--staging-trace") {
            detail::ScopedSwitchProofTrace trace([](const detail::SwitchProofPhase& phase) {
                std::cerr << "proof phase=" << phase.phase << " owner=" << phase.owner_steps
                    << " total=" << phase.steps << " staging=" << phase.staging
                    << " retained=" << phase.retained << '\n';
            });
            switch_v2_full_model_staging(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--staging-tests") {
            switch_v2_full_model_staging(); switch_v2_synchronous_limits_and_refusals(); return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--lease-check") return lease_child(fs::path(argv[2]));
#ifdef _WIN32
        std::wstring executable(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        require(length != 0 && length < executable.size(), "Cannot determine service test executable path");
        executable.resize(length);
        const fs::path program(executable);
#else
        const auto program = fs::absolute(argv[0]);
#endif
        {
            Fixture fixture; const auto project = fixture.project_path;
            for (const std::size_t boundary_length : {259u, 260u, 261u}) {
                const auto nested = project / std::string(boundary_length - project.native().size() - 1, 'd');
                fs::create_directories(detail::physical_path(nested));
            }
            MappingService service(fixture.roots());
            require(!service.open_project(project).mutation_frozen, "Service metadata traversal failed at MAX_PATH boundary");
        }
        independent_same_partition_commits();
        independent_client_aliases();
        independent_draft_preparation();
        record_and_dependency_conflicts();
        absolute_symbol_module_conflicts();
        explicit_rebase_and_identity_collision();
        a_full_operation_journal_forgets_what_has_expired();
        journal_load_forgets_expired_entries_and_checks_live_ones();
        journal_problem_is_reported_and_the_rest_loads();
        unreadable_journal_file_moves_out_of_the_journal();
        activity_lists_a_running_commit();
        activity_phases_of_a_commit_and_open();
        journal_busy_lock_does_not_freeze_until_restart();
        views_generations_and_limits();
        roots_images_and_creation();
        seed_and_definition_intentions();
        edits_of_a_section_with_a_claim_use_the_original();
        duplicate_requests_and_restart();
        external_advance_between_prepare_and_publish();
        external_same_after_is_unknown();
        published_inverse_reconciliation();
        reconcile_preserves_later_preparation();
        restart_requires_owned_return_proof();
        ancestor_fence();
        recovered_and_unprovable_outcomes();
        function_saved_capture_and_atomic_history();
        function_dirty_capture_and_generation_fences();
        function_atomic_refusals_and_limits();
        function_changed_base_and_foreign_coordinators();
        function_detached_effects_and_short_edge_rollback();
        function_budget_admission_and_reclamation();
        function_private_analysis_and_promotion_races();
        function_two_promotions_and_deadline();
        function_callbacks_are_unlocked_and_fenced();
        function_full_model_staging_precedes_work();


        library_list_uses_service_loader();
        local_settings_are_kept_by_service();
        service_name_preview_releases_on_edit();service_apply_names_tests();service_create_modules_tests();service_created_allocation_rpc_move();
        names_list_bulk_group();
        names_list_needs_confirmation();
        names_list_journal_reads_back();
        names_list_budgets_and_cancelled_adoption();
        switch_v2_reproof_transaction();
        switch_v2_adoption_keeps_unchanged_relations();
        switch_v2_final_recheck_spans_draft_groups();
        switch_v2_final_fold_state();
        mixed_switch_reproof_transaction();
        ordinary_mixed_reproof_transaction();
        switch_v2_preview_adoption_and_replay();
        switch_v2_synchronous_limits_and_refusals();
        switch_v2_full_model_staging();
        lease_two_processes(program);
        std::cout << "Native service scenarios passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
