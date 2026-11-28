#include "diffzilla/edit.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <new>
#include <type_traits>
#include "test_case.hpp"

namespace {
thread_local std::ptrdiff_t allocations_before_failure = -1;

void* allocate(std::size_t size)
{
    if (allocations_before_failure == 0) throw std::bad_alloc();
    if (allocations_before_failure > 0) --allocations_before_failure;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc();
}
} // namespace

void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void operator delete(void* pointer) noexcept { std::free(pointer); }
void operator delete[](void* pointer) noexcept { std::free(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
void operator delete[](void* pointer, std::size_t) noexcept { std::free(pointer); }

namespace {
using namespace diffzilla;

static_assert(std::is_same_v<decltype(std::declval<ProjectEditor&>().prepare_save("Save")), ProjectChanges>);
static_assert(noexcept(std::declval<const ProjectEditor&>().is_dirty()));

using ::diffzilla::test::require;

template<class Function> void rejects(Function function, std::string_view fragment = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(fragment) != std::string_view::npos,
                "Unexpected save-history diagnostic");
        return;
    }
    throw std::runtime_error("Expected save-history validation rejection");
}

template<class T> const T& record(const std::vector<T>& records, std::string_view id)
{
    const auto found = std::ranges::find(records, id, &T::id);
    if (found == records.end()) throw std::runtime_error("Missing save-history fixture entity");
    return *found;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            const auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-editor-save-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = candidate; return; }
        }
        throw std::runtime_error("Cannot create save-history test directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
    std::filesystem::path path;
};

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Synthetic save history";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x40000};
    p.sections = {{"section", ".data", Rva{0x1000}, 0x40000}};
    p.modules = {{"module", "main", "main.obj", "modules/main.toml"}};
    p.contributions = {{"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
                       {"right", "module", "section", Rva{0x1020}, 0x3efe0, SectionKind::Data, 4}};
    p.symbols = {{"symbol-left", "_left", {}, "left", Rva{0x1000}},
                 {"symbol-right", "_right", {}, "right", Rva{0x1020}}};
    p.references = {{"reference", "right", Rva{0x1020}, RelocationKind::Dir32, "symbol-left", 0,
                    Rva{0x1000}, ReferenceState::Accepted}};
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

void rebind(ProjectEditor& editor, std::string_view reference = "reference")
{
    editor.apply("Rebind reference", [&](Project& p) {
        auto replacement = rebind_project_reference(p, reference, "symbol-right");
        *std::ranges::find(p.references, reference, &ProjectReference::id) = std::move(replacement);
    });
}

ProjectCommit save(ProjectEditor& editor)
{
    const auto changes = editor.prepare_save("Save session changes");
    auto result = commit_project_changes(editor.base(), changes);
    editor.mark_saved(result.snapshot);
    return result;
}

void require_origin(const ProjectEditor& editor, const ProjectSnapshot& snapshot)
{
    require(editor.base().project().digest == snapshot.project().digest
        && editor.draft().digest == snapshot.project().digest
        && editor.draft().root == snapshot.project().root
        && editor.draft().files == snapshot.project().files
        && &editor.draft().files.view() == &snapshot.project().files.view(), "Saved origin bookkeeping did not advance together");
}

void save_undo_save_redo()
{
    Session session;
    auto& editor = session.editor;
    require(!editor.is_dirty(), "New editor is dirty");
    rebind(editor);
    require(editor.is_dirty(), "Rebinding did not mark the draft dirty");
    const auto rebound = save(editor);
    require(!rebound.change_id.empty() && !editor.is_dirty() && editor.can_undo(), "Save discarded history or remained dirty");
    require_origin(editor, rebound.snapshot);
    require(editor.undo() && editor.is_dirty() && editor.can_redo(), "Undo after Save did not produce a dirty draft");
    require(record(editor.draft().references, "reference").target_id == "symbol-left", "Undo restored wrong binding");
    const auto reversal = save(editor);
    require(!editor.is_dirty() && editor.can_redo(), "Saving an undo discarded redo");
    require_origin(editor, reversal.snapshot);
    const auto reopened = load_project_snapshot(editor.draft().root);
    require(reopened.project().files == session.original.project().files, "Saving undo did not restore original disk bytes");
    require(editor.redo() && editor.is_dirty(), "Redo after saving an undo did not become dirty");
    const auto redone = save(editor);
    require(redone.snapshot.project().files == rebound.snapshot.project().files, "Saved redo differs from first saved binding");
    require(redone.change_id == rebound.change_id, "Identical redo did not reuse its receipt");
    require(editor.undo() && editor.is_dirty() && editor.redo() && !editor.is_dirty(), "Redo to saved history position is not clean");
}

void branch_clean_position()
{
    Session session;
    auto& editor = session.editor;
    editor.apply("First branch", [](Project& p) { p.name = "first"; });
    save(editor);
    require(editor.undo() && editor.is_dirty(), "Undo across saved point is clean");
    editor.apply("Replacement branch", [](Project& p) { p.name = "replacement"; });
    require(editor.is_dirty() && !editor.can_redo(), "Same-depth branch reused discarded clean position");
    require(editor.undo() && editor.is_dirty() && editor.redo() && editor.is_dirty(), "Abandoned clean branch became reachable");
    const auto replacement = save(editor);
    require(!editor.is_dirty(), "Saving replacement branch did not set new clean point");
    editor.undo();
    editor.reset(replacement.snapshot);
    require(!editor.is_dirty() && !editor.can_undo() && !editor.can_redo(), "Explicit reset retained dirty state or history");
    rejects([&] { editor.mark_saved(replacement.snapshot); }, "prepared save");
}

void fences_and_rejected_adoption()
{
    Session session;
    auto& editor = session.editor;
    rejects([&] { editor.mark_saved(session.original); }, "prepared save");
    rebind(editor);
    const auto changes = editor.prepare_save("Prepared binding");
    const auto committed = commit_project_changes(editor.base(), changes);
    rejects([&] { editor.mark_saved(session.original); }, "prepared save");
    const auto copy = saved(editor.draft(), session.directory.path / "different-root");
    require(copy.project().digest == committed.snapshot.project().digest, "Fixture copy differs in content");
    rejects([&] { editor.mark_saved(copy); }, "prepared save");
    require(editor.is_dirty() && editor.base().project().digest == session.original.project().digest,
            "Rejected adoption modified editor origin");

    editor.apply("Intervening edit", [](Project& p) { p.name = "temporary"; });
    editor.undo();
    rejects([&] { editor.mark_saved(committed.snapshot); }, "prepared save");
    (void)editor.prepare_save("Prepare same content again");
    editor.undo();
    editor.redo();
    rejects([&] { editor.mark_saved(committed.snapshot); }, "prepared save");
    (void)editor.prepare_save("Prepare after undo and redo");
    editor.mark_saved(committed.snapshot);
    require(!editor.is_dirty() && editor.can_undo() && editor.can_redo(), "Valid retry lost history or clean point");
    rejects([&] { editor.mark_saved(committed.snapshot); }, "prepared save");
}

void no_ops_preserve_fence_and_redo()
{
    Session session;
    auto& editor = session.editor;
    const auto none = editor.prepare_save("No changes");
    require(none.empty() && !editor.undo() && !editor.redo(), "Initial no-op changed history");
    require(!editor.apply("No-op", [](Project&) {}), "No-op edit added a group");
    rejects([&] { (void)editor.prepare_save(""); });
    rejects([&] { editor.apply("Invalid edit", [](Project& p) { p.id = "other"; }); });
    rejects([&] { editor.apply("Reentrant save", [&](Project&) { (void)editor.prepare_save("Nested"); }); });
    const auto original = commit_project_changes(editor.base(), none);
    editor.mark_saved(original.snapshot);
    require(original.change_id.empty() && !editor.is_dirty(), "No-op save created a receipt or dirty state");

    rebind(editor);
    editor.undo();
    const auto labels = editor.redo_labels();
    const auto undone = editor.prepare_save("Save while redo exists");
    require(!editor.apply("Still unchanged", [](Project&) {}), "No-op discarded redo");
    const auto result = commit_project_changes(editor.base(), undone);
    editor.mark_saved(result.snapshot);
    require(!editor.is_dirty() && editor.redo_labels() == labels, "No-op Save cleared redo");
    require(editor.redo() && editor.is_dirty(), "Redo after no-op Save is not dirty");
}

void stale_commit_preserves_session()
{
    Session session;
    auto& editor = session.editor;
    rebind(editor);
    const auto prepared = editor.prepare_save("Local binding");
    auto external = session.original.project();
    external.name = "External edit";
    const auto external_result = commit_project_changes(session.original,
        prepare_project_changes(session.original, external, "Competing edit"));
    rejects([&] { (void)commit_project_changes(editor.base(), prepared); }, "Project changed on disk; reload before saving.");
    rejects([&] { editor.mark_saved(external_result.snapshot); }, "prepared save");
    require(editor.is_dirty() && editor.can_undo() && record(editor.draft().references, "reference").target_id == "symbol-right",
            "Stale commit discarded the draft or history");
    require_origin(editor, session.original);
    require(load_project_snapshot(editor.draft().root).project().digest == external_result.snapshot.project().digest,
            "Stale commit changed external files");
}

void require_location(const ProjectReference& reference, const ProjectSnapshot& snapshot)
{
    const auto& expected = record(snapshot.project().references, reference.id);
    require(reference.file == expected.file && reference.line == expected.line, "Reference retained an obsolete CSV location");
    const auto rows = parse_csv(snapshot.project().files.at(reference.file));
    require(reference.line >= 2 && reference.line <= rows.size() && rows.at(reference.line - 1).at(0) == reference.id,
            "Reference location does not identify its saved CSV row");
}

void repartition_refreshes_history_locations()
{
    TemporaryDirectory directory;
    auto project = fixture();
    project.references.clear();
    for (std::uint32_t i = 0; i < 4096; ++i) {
        project.references.push_back({"ref-" + std::to_string(i), "right", Rva{0x1020 + i * 0x20},
            RelocationKind::Dir32, "symbol-left", 0, Rva{0x1000}, ReferenceState::Accepted});
    }
    const auto original = saved(project, directory.path / "base");
    ProjectEditor editor(original);
    const auto old_file = record(editor.draft().references, "ref-4095").file;
    rebind(editor, "ref-4095");
    editor.apply("Add reference past row budget", [](Project& p) {
        p.references.push_back({"000-added", "right", Rva{0x1028}, RelocationKind::Dir32,
            "symbol-left", 0, Rva{0x1000}, ReferenceState::Accepted});
    });
    const auto split = save(editor);
    const auto& moved = record(editor.draft().references, "ref-4095");
    require(moved.file != old_file, "Fixture did not split the original relocation partition");
    require_location(moved, split.snapshot);
    require_location(record(editor.draft().references, "000-added"), split.snapshot);
    require(editor.undo() && editor.undo(), "Cannot undo through partitioning save");
    const auto& restored = record(editor.draft().references, "ref-4095");
    require(restored.target_id == "symbol-left", "Undo across split retained rebound target");
    require_location(restored, split.snapshot);
    const auto undone = save(editor);
    require(editor.can_redo() && !editor.is_dirty(), "Saving after split lost redo history");
    require(editor.redo(), "Cannot redo old binding after second save");
    require_location(record(editor.draft().references, "ref-4095"), undone.snapshot);
    require(editor.redo(), "Cannot restore reference absent from saved base");
    const auto& added = record(editor.draft().references, "000-added");
    require(added.file.empty() && added.line == 0, "Restored unsaved reference retained a nonexistent saved row");
    const auto redone = save(editor);
    require(redone.snapshot.project().files == split.snapshot.project().files, "Redo after partitioning changed serialized mapping");
    require_location(record(editor.draft().references, "000-added"), redone.snapshot);
}

class AllocationFailure {
public:
    explicit AllocationFailure(std::ptrdiff_t count) { allocations_before_failure = count; }
    ~AllocationFailure() { allocations_before_failure = -1; }
};

void failed_adoption_is_retryable()
{
    Session session;
    auto& editor = session.editor;
    rebind(editor);
    editor.apply("Rename project", [](Project& p) { p.name = "Saved name"; });
    editor.apply("Future rename", [](Project& p) { p.name = "Future name"; });
    editor.undo();
    const auto prepared = editor.prepare_save("Commit before adopting");
    const auto committed = commit_project_changes(editor.base(), prepared);
    const auto* draft_before = &editor.draft();
    const auto undo_before = editor.undo_labels();
    const auto redo_before = editor.redo_labels();
    std::ptrdiff_t failures = 0;
    bool adopted = false;
    for (std::ptrdiff_t count = 0; count < 4096; ++count) {
        bool failed = false;
        {
            AllocationFailure fault(count);
            try { editor.mark_saved(committed.snapshot); }
            catch (const std::bad_alloc&) { failed = true; }
        }
        if (!failed) { adopted = true; break; }
        ++failures;
        require(&editor.draft() == draft_before && editor.is_dirty(), "Failed adoption published a draft or clean marker");
        require_origin(editor, session.original);
        require(editor.undo_labels() == undo_before && editor.redo_labels() == redo_before,
                "Failed adoption changed undo or redo history");
    }
    require(adopted && failures > 10, "Allocation-failure loop did not reach every adoption stage");
    require_origin(editor, committed.snapshot);
    require(!editor.is_dirty() && editor.undo_labels() == undo_before && editor.redo_labels() == redo_before,
            "Retried adoption lost history or clean point");
    require(editor.undo() && editor.draft().name == session.original.project().name && editor.is_dirty(),
            "Undo after retried adoption failed");
    require(editor.redo() && !editor.is_dirty() && editor.redo() && editor.is_dirty(),
            "Retried adoption lost the clean point or future redo");
    require(load_project_snapshot(editor.draft().root).project().digest == committed.snapshot.project().digest,
            "Adoption retry modified committed disk metadata");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"save_undo_save_redo", save_undo_save_redo},
        {"branch_clean_position", branch_clean_position},
        {"fences_and_rejected_adoption", fences_and_rejected_adoption},
        {"no_ops_preserve_fence_and_redo", no_ops_preserve_fence_and_redo},
        {"stale_commit_preserves_session", stale_commit_preserves_session},
        {"repartition_refreshes_history_locations", repartition_refreshes_history_locations},
        {"failed_adoption_is_retryable", failed_adoption_is_retryable},
    });
}
