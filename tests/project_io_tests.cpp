#include "diffzilla/annotations.hpp"
#include "old_build_tables.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/edit.hpp"
#include "../src/project_transaction.hpp"
#include "../src/portable_path.hpp"

#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <stdexcept>
#include <type_traits>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
#include "test_case.hpp"

namespace {
using namespace diffzilla;
namespace fs = std::filesystem;

static_assert(!std::is_default_constructible_v<ProjectSnapshot>);
static_assert(!std::is_constructible_v<ProjectSnapshot, Project>);
static_assert(std::is_nothrow_copy_constructible_v<ProjectSnapshot>);
static_assert(std::is_nothrow_move_constructible_v<ProjectSnapshot>);
static_assert(std::is_nothrow_copy_assignable_v<ProjectSnapshot>);
static_assert(std::is_nothrow_move_assignable_v<ProjectSnapshot>);
static_assert(std::is_same_v<decltype(std::declval<ProjectSnapshot&>().project()), const Project&>);

using ::diffzilla::test::require;

template<typename Function>
void rejects(Function&& function, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("unexpected diagnostic: ") + error.what());
        return;
    }
    throw std::runtime_error("expected ValidationError");
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-project-io-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

std::string read(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    require(static_cast<bool>(input), "cannot read test file");
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    require(static_cast<bool>(output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()))),
            "cannot write test file");
}

// The whole-range hash partition of a family, where a small table's rows live.
std::string shard(std::string_view family, std::string_view)
{
    return std::string(family) + "/idrange-00000000-100000000.csv";
}
// A narrower hash partition than repack would choose.
const std::string narrow_symbol_hashes = "symbols/idrange-80000000-100000000.csv";

Project fixture()
{
    Project project;
    project.id = "project-id";
    project.name = "Synthetic project";
    project.image = {"image-id", "Synthetic image", sha256("synthetic image"), 0x400000, 0x6000};
    project.sections = {{"section-id", ".mapped", Rva{0x1000}, 0x5000}};
    project.modules = {{"module-id", "module", "nested/module.obj", "modules/custom-placement.toml"}};
    project.contributions = {
        {"code-id", "module-id", "section-id", Rva{0x1000}, 0x1000, SectionKind::Code, 16, false, "source-id:1"},
        {"bss-id", "module-id", "section-id", Rva{0x3000}, 64, SectionKind::Bss, std::nullopt, false, "source-id:2"}};
    project.symbols = {
        {"code-symbol", "_entry", "", "code-id", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 16, "", "", ""},
        {"data-symbol", "_buffer", "Buffer", "bss-id", Rva{0x3008}, SymbolBinding::External, SymbolKind::Data, 4, "type-a", "catalog-symbol", ""},
        {"external-symbol", "_external", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Function,
         std::nullopt, "", "", ""}};
    project.references = {
        {"reference-a", "code-id", Rva{0x1000}, RelocationKind::Dir32, "data-symbol", -4, Rva{0x3004}, ReferenceState::Accepted, "", "", 0},
        {"reference-b", "code-id", Rva{0x1004}, RelocationKind::Rel32, "anchor:bss-id", 8, Rva{0x3008}, ReferenceState::Accepted, "", "", 0}};
    project.types = {{"type-a", "Opaque", 16, 4, "types/original.toml"},
                     {"type-b", "", std::nullopt, std::nullopt, "types/original.toml"}};
    project.extra_tables = {
        {"sources.csv", {"id","label","sha256","records"}, {{"source-id","legacy.csv",sha256("source"),"10"}}},
        {shard("aliases","alias-id"), {"id","symbol","name","source","record"}, {{"alias-id","data-symbol","old_name","source-id","3"}}},
        {shard("evidence","evidence-id"), {"id","kind","entity","source","record","detail"},
            {{"evidence-id","note","data-symbol","source-id","4","A comma, and a \"quote\""}}},
        {shard("ranges","range-id"), {"id","module","section","start","end","locked","source","record"},
            {{"range-id","module-id","section-id","0x1000","0x1040","false","source-id","5"}}}};
    return project;
}

void removes_empty_symbol_partition(bool addressed)
{
    Temporary directory;
    const auto root = directory.path / "project";
    auto project = fixture();
    const auto symbol = project.symbols[addressed ? 0 : 2];
    project.symbols.clear();
    project.references.clear();
    std::erase_if(project.extra_tables, [](const auto& table) { return table.path != "sources.csv"; });
    save_project_new(project, root);
    write(root / "notes.txt", "Retain this file.\n");
    ProjectEditor editor(load_project_snapshot(root));
    const auto empty = editor.base().project().digest;
    const auto save = [&](const char* description) {
        auto publication = commit_project_changes(editor.base(), editor.prepare_save(description));
        editor.mark_saved(std::move(publication.snapshot));
    };
    require(editor.apply("Add symbol", [&](Project& draft) { draft.symbols.push_back(symbol); }), "The symbol was not added");
    save("Save symbol");
    const auto populated = editor.base().project().digest;
    const auto& files = editor.base().project().files;
    const auto partition = std::ranges::find_if(files, [](const auto& file) { return file.first.starts_with("symbols/"); });
    require(partition != files.end(), "Save did not create a symbol partition");
    const auto file = partition->first;
    require(file.starts_with("symbols/idrange-") != addressed, "The fixture is in the wrong kind of partition");
    require(editor.apply("Delete last symbol", [](Project& draft) { draft.symbols.clear(); }), "The symbol was not deleted");
    save("Save empty mapping");
    require(!fs::exists(root / file) && load_project_snapshot(root).project().digest == empty &&
            editor.base().project().digest == empty, "The empty partition remained in the saved digest");
    require(editor.undo(), "The deletion could not be undone");
    save("Save restored symbol");
    require(load_project_snapshot(root).project().digest == populated && fs::exists(root / file),
            "Undo and Save did not restore the original digest and partition");
    require(read(root / "notes.txt") == "Retain this file.\n", "Save touched a file it did not write");
}

void preserves_legacy_header_only_partitions()
{
    Temporary directory;
    const auto root = directory.path / "project";
    auto project = fixture();
    project.symbols = {project.symbols[0], project.symbols[2]};
    project.references.clear();
    std::erase_if(project.extra_tables, [](const auto& table) { return table.path != "sources.csv"; });
    save_project_new(project, root);
    std::map<std::string, std::string> headers;
    const auto original = load_project_snapshot(root);
    for (const auto& [path, bytes] : original.project().files) {
        if (!path.starts_with("symbols/")) continue;
        const auto header = bytes.substr(0, bytes.find('\n') + 1);
        require(!header.empty(), "The partition has no header");
        headers.emplace(path, header);
        write(root / path, header);
    }
    require(headers.size() == 2, "Expected an address and a hashed partition");
    ProjectEditor editor(load_project_snapshot(root));
    require(editor.draft().symbols.empty(), "The header-only project still has symbols");
    require(editor.apply("Rename module", [](Project& draft) { draft.modules.front().name = "Renamed module"; }),
            "The save fixture has no edit");
    auto publication = commit_project_changes(editor.base(), editor.prepare_save("Save renamed module"));
    const auto reopened = load_project_snapshot(root);
    require(reopened.project().digest == publication.snapshot.project().digest, "The header-only mapping did not reopen");
    for (const auto& [path, header] : headers)
        require(read(root / path) == header, "Save changed the bytes of a legacy header-only partition");
}

void csv_quoting_and_encodings()
{
    const std::vector<std::string> header{"first","second","third"};
    const std::vector<std::vector<std::string>> rows{{"","a,b","\"quoted\""},{"plain","Київ",""}};
    const auto text = write_csv(header, rows);
    auto parsed = parse_csv(text);
    require(parsed.front() == header && parsed[1] == rows[0] && parsed[2] == rows[1], "CSV quoting round trip");
    require(parse_csv("a,b\n1,\n")[1][1].empty(), "trailing empty field lost");
    rejects([] { parse_csv("a\n\"unterminated\n"); }, "line break");
    rejects([] { parse_csv("a\n\"x\"tail\n"); }, "after quoted");
    rejects([] { parse_csv("a\nx\"y\n"); }, "unquoted");
    rejects([] { parse_csv("a\r\n"); }, "line break");
    rejects([] { parse_csv(std::string("a\0b", 3)); }, "NUL");
    rejects([] { parse_csv(std::string("\xc0\xaf", 2)); }, "UTF-8");
    rejects([] { parse_csv(std::string("\xed\xa0\x80", 3)); }, "UTF-8");
    rejects([] { parse_csv(std::string("\xf0\x9f", 2)); }, "UTF-8");
    rejects([] { write_csv({"a"}, {{"embedded\nline"}}); }, "line break");
}

void csv_budgets()
{
    rejects([] { parse_csv(std::string(64 * 1024 + 1, 'x')); }, "64 KiB");
    rejects([] { parse_csv(std::string(512 * 1024 + 1, 'x')); }, "512 KiB");
    std::string too_many = "header\n";
    for (unsigned index = 0; index < 4097; ++index) too_many += "row\n";
    rejects([&] { parse_csv(too_many); }, "4096");
    rejects([] { write_csv({"a"}, {{std::string(32 * 1024, '"')}}); }, "64 KiB");
    rejects([] { write_csv({"a","b"}, {{"one"}}); }, "column");
}

void save_reopen_and_preserve_bytes()
{
    Temporary temporary;
    const auto directory = temporary.path / "original";
    save_project_new(fixture(), directory);
    auto loaded = load_project(directory);
    require(loaded.digest.size() == 64 && loaded.references.size() == 2, "snapshot or references missing");
    require(loaded.references[0].line == 2 && loaded.references[0].file.starts_with("relocs/"), "reference placement missing");
    const auto unknown = std::ranges::find(loaded.types, "type-b", &OpaqueType::id);
    require(unknown != loaded.types.end() && !unknown->size && !unknown->alignment, "unknown type fields became defaults");
    require(loaded.extra_tables.size() == 4, "retained auxiliary tables missing");
    auto section_text = read(directory / "sections.csv");
    section_text.replace(section_text.find("0x1000"), 6, "4096");
    write(directory / "sections.csv", section_text);
    const auto module_path = directory / "modules/custom-placement.toml";
    write(module_path, "# Preserve this comment.\n" + read(module_path));
    write(directory / "README.md", "Not native metadata.\n");
    loaded = load_project(directory);
    save_project_new(loaded, temporary.path / "copy");
    const auto copy = load_project(temporary.path / "copy");
    require(copy.files == loaded.files && copy.digest == loaded.digest, "no-op save reformatted metadata");
    require(copy.modules.front().file == "modules/custom-placement.toml", "module placement changed");
    rejects([&] { save_project_new(loaded, temporary.path / "copy"); }, "must not exist");
}


// Removes a path from project.toml's file list, as a hand edit that deletes the file on purpose would.
void unlist(const fs::path& root, const std::string& path)
{
    auto manifest = read(root / "project.toml");
    const auto line = "    \"" + path + "\",\n";
    const auto at = manifest.find(line);
    require(at != std::string::npos, "project.toml does not list " + path);
    manifest.erase(at, line.size());
    write(root / "project.toml", manifest);
}

void absent_sources_table_round_trip()
{
    Temporary temporary;
    auto initial = fixture();
    initial.extra_tables.clear();
    for (auto& contribution : initial.contributions) contribution.provenance.clear();
    save_project_new(initial, temporary.path / "original");
    auto loaded = load_project(temporary.path / "original");
    require(loaded.files.contains("sources.csv"), "fresh project omitted its empty sources table");
    save_project_new(loaded, temporary.path / "with-empty-sources");
    require(load_project(temporary.path / "with-empty-sources").files == loaded.files,
            "existing empty sources table changed on ordinary save");
    require(fs::remove(loaded.root / "sources.csv"), "could not remove synthetic empty sources table");
    rejects([&] { (void)load_project(loaded.root); }, "1 file project.toml lists is missing: sources.csv");
    unlist(loaded.root, "sources.csv");
    loaded = load_project(loaded.root);
    require(!loaded.files.contains("sources.csv"), "missing sources table was synthesized during loading");
    save_project_new(loaded, temporary.path / "without-sources");
    const auto copy = load_project(temporary.path / "without-sources");
    require(copy.files == loaded.files && copy.digest == loaded.digest,
            "ordinary save added an absent empty sources table");
}

void complete_writer_preserves_removed_auxiliary_families()
{
    Temporary temporary;
    auto initial = fixture(); initial.extra_tables.clear();
    for (auto& contribution : initial.contributions) contribution.provenance.clear();
    save_project_new(initial, temporary.path / "original");
    const auto snapshot = load_project_snapshot(temporary.path / "original");
    ProjectEditor editor(snapshot);
    editor.apply("Remove empty source family", [](Project& draft) { draft.extra_tables.clear(); });
    const auto changes = editor.prepare_save("Remove empty source family");
    const auto saved = commit_project_changes(snapshot, changes);
    require(!saved.snapshot.project().files.contains("sources.csv"), "Incremental writer recreated a removed source family");
    save_project_new(editor.draft(), temporary.path / "complete");
    const auto copied = load_project(temporary.path / "complete");
    require(copied.files == saved.snapshot.project().files,
        "Complete writer recreated a removed source family and disagrees with the incremental writer");
}

void reserved_metadata_paths_are_rejected()
{
    Temporary temporary;
    for (const auto name : {"CONIN$", "conout$", "COM0", "lpt0", "NUL", "AUX"}) {
        auto project = fixture();
        project.modules.front().file = "modules/" + std::string(name) + ".toml";
        rejects([&] { save_project_new(project, temporary.path / "rejected"); }, "reserved Windows path component");
        require(!fs::exists(temporary.path / "rejected"), "reserved metadata path published output");
    }
}

#ifdef _WIN32
void unicode_path_collisions_are_rejected()
{
    Temporary temporary;
    auto project = fixture();
    project.types[0].bundle = "types/Тип.toml";
    project.types[1].bundle = "types/тип.toml";
    rejects([&] { save_project_new(project, temporary.path / "types-collision"); }, "collide on Windows");
    require(!fs::exists(temporary.path / "types-collision"), "Unicode type path collision published output");
    project = fixture();
    project.modules.front().object_path = "Модуль.obj";
    project.modules.push_back({"other-module", "other", "модуль.obj", "modules/other.toml"});
    rejects([&] { save_project_new(project, temporary.path / "object-collision"); }, "duplicate object path");
    require(fs::is_empty(temporary.path), "Unicode collision left output or staging files");
}

void locked_reference_destination_is_atomic()
{
    Temporary temporary;
    save_project_new(fixture(), temporary.path / "project");
    const auto snapshot = load_project_snapshot(temporary.path / "project");
    const auto original = snapshot.project().references.front();
    const auto rebound = rebind_project_reference(snapshot.project(), original.id, "anchor:bss-id");
    const auto destination = snapshot.project().root / original.file;
    {
        struct FileHandle {
            HANDLE value;
            ~FileHandle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
        } locked{CreateFileW(destination.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        require(locked.value != INVALID_HANDLE_VALUE, "could not lock synthetic destination against deletion");
        rejects([&] { save_reference(snapshot, rebound); }, "atomic publication failed");
        require(read(destination) == snapshot.project().files.at(original.file),
                "failed atomic replacement changed the original reference file");
    }
    for (const auto& item : fs::directory_iterator(destination.parent_path())) {
        require(!item.path().filename().string().starts_with(".diffzilla-reference-"),
                "failed replacement leaked its temporary file");
    }
    require(load_project(snapshot.project().root).files == snapshot.project().files,
            "failed replacement changed metadata");
    save_reference(snapshot, rebound);
    const auto updated = load_project(snapshot.project().root);
    const auto reference = std::ranges::find(updated.references, original.id, &ProjectReference::id);
    require(reference->target_id == rebound.target_id && reference->addend == rebound.addend,
            "replacement did not recover after the destination lock was released");
}
#endif

void rename_and_move_type_bundles()
{
    Temporary temporary;
    save_project_new(fixture(), temporary.path / "original");
    auto project = load_project(temporary.path / "original");
    auto type = std::ranges::find(project.types, "type-a", &OpaqueType::id);
    type->name = "Renamed type";
    type->bundle = "types/moved.toml";
    project.modules.front().file = "modules/moved.toml";
    project.modules.front().name = "renamed module";
    save_project_new(project, temporary.path / "moved");
    const auto loaded = load_project(temporary.path / "moved");
    const auto moved = std::ranges::find(loaded.types, "type-a", &OpaqueType::id);
    require(moved != loaded.types.end() && moved->name == "Renamed type" && moved->bundle == "types/moved.toml", "type identity/placement changed");
    const auto symbol = std::ranges::find(loaded.symbols, "data-symbol", &ProjectSymbol::id);
    require(symbol->type_id == "type-a", "type rename broke symbol reference");
    require(!loaded.files.contains("modules/custom-placement.toml") && loaded.files.contains("modules/moved.toml"), "module move left old identity file");
    require(loaded.files.at("sections.csv") == project.files.at("sections.csv"), "type move changed unrelated metadata");
}

void atomic_reference_and_stale_snapshot()
{
    Temporary temporary;
    save_project_new(fixture(), temporary.path / "project");
    const auto loaded = load_project_snapshot(temporary.path / "project");
    const auto& snapshot = loaded.project();
    const auto reference = snapshot.references.front();
    const auto before_time = fs::last_write_time(snapshot.root / reference.file);
    save_reference(loaded, reference);
    require(fs::last_write_time(snapshot.root / reference.file) == before_time, "no-op edit rewrote reference file");
    auto rebound = rebind_project_reference(snapshot, reference.id, "anchor:bss-id");
    require(rebound.addend == 4, "fixture rebinding does not preserve target");
    save_reference(loaded, rebound);
    const auto reloaded = load_project_snapshot(snapshot.root);
    const auto& updated = reloaded.project();
    require(updated.digest != snapshot.digest, "changed snapshot digest did not change");
    const auto changed = std::ranges::find(updated.references, reference.id, &ProjectReference::id);
    require(changed->target_id == "anchor:bss-id" && changed->addend == 4, "reference row not persisted");
    for (const auto& [path, contents] : snapshot.files) {
        if (path != reference.file) require(updated.files.at(path) == contents, "reference edit changed another file");
    }
    const auto old_rows = parse_csv(snapshot.files.at(reference.file));
    const auto new_rows = parse_csv(updated.files.at(reference.file));
    require(old_rows[2] == new_rows[2], "reference edit changed neighboring row");
    rejects([&] { save_reference(loaded, rebound); }, "Project changed on disk; reload before saving.");
    write(updated.root / "project.toml", read(updated.root / "project.toml") + "# external edit\n");
    rejects([&] { save_reference(reloaded, *changed); }, "stale");
}

void snapshot_refresh_reuses_only_exact_validated_bytes()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    const auto unchanged = refresh_project_snapshot(base);
    require(unchanged.project().files == base.project().files, "Refresh changed unchanged metadata");
    require(&unchanged.project() == &base.project(), "Unchanged refresh rebuilt the validated model");
    const auto manifest = root / "project.toml";
    const auto original = read(manifest); auto modified = original;
    const auto position = modified.find("Synthetic project");
    require(position != std::string::npos, "Refresh fixture name was not serialized");
    modified.replace(position, 17, "Alternate project");
    require(modified.size() == original.size(), "Refresh test must preserve metadata size");
    const auto stamp = fs::last_write_time(manifest);
    write(manifest, modified); fs::last_write_time(manifest, stamp);
    const auto changed = refresh_project_snapshot(base);
    require(changed.project().name == "Alternate project" && changed.project().digest != base.project().digest,
            "Refresh relied on unchanged size/timestamp instead of exact bytes");
    require(&changed.project() != &base.project() && base.project().name == "Synthetic project",
            "Changed refresh mutated or reused the old model");
    const auto unchanged_changed = refresh_project_snapshot(changed);
    require(&unchanged_changed.project() == &changed.project(), "Changed snapshot was not reusable afterward");
    write(manifest, "not valid TOML [");
    rejects([&] { (void)refresh_project_snapshot(changed); }, "project.toml");
    require(base.project().files.at("project.toml") == original, "Rejected refresh changed retained origin bytes");
    write(manifest, original);
    require(&refresh_project_snapshot(base).project() == &base.project(), "Restored exact bytes lost reuse");
    fs::remove(manifest);
    rejects([&] { (void)refresh_project_snapshot(base); }, "required");
    write(manifest, original);
    auto moved_from = base; const auto retained = std::move(moved_from);
    require(&retained.project() == &base.project(), "Snapshot move changed the retained model");
    rejects([&] { (void)refresh_project_snapshot(moved_from); }, "moved-from project snapshot");
    fs::rename(root, temporary.path / "moved");
    rejects([&] { (void)refresh_project_snapshot(base); }, "does not exist");
}

void snapshot_refresh_bounds_read_time_text_validation()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    std::uint64_t bytes = 0;
    for (const auto& [path, text] : base.project().files) { (void)path; bytes += text.size(); }
    SnapshotRefreshStats statistics; statistics.files_read = 999;
    const auto refreshed = refresh_project_snapshot(base, &statistics);
    require(&refreshed.project() == &base.project() && statistics.model_reused, "Refresh profiling lost model reuse");
    require(statistics.files_read == base.project().files.size() && statistics.bytes_read == bytes,
            "Refresh counters did not describe the actual metadata read or reset per call");
    require(statistics.parse_ms == 0, "Unchanged refresh entered model parsing");
    require(statistics.text_validation_input_bytes == 0 && statistics.reused_text_bytes == bytes,
            "Unchanged refresh revalidated known exact text bytes");
    const auto manifest = root / "project.toml"; const auto modified = read(manifest) + "# changed metadata\n";
    write(manifest, modified);
    const auto changed = refresh_project_snapshot(base, &statistics);
    require(!statistics.model_reused && changed.project().digest != base.project().digest,
            "Changed refresh reused the old model or profiling state");
    require(statistics.text_validation_input_bytes == modified.size()
            && statistics.reused_text_bytes == bytes - base.project().files.at("project.toml").size(),
            "Refresh text validation was not bounded by changed file bytes");
    const auto& original = base.project().files.at("project.toml");
    auto invalid = original; invalid.push_back(char{});
    write(manifest, invalid);
    rejects([&] { (void)refresh_project_snapshot(base, &statistics); }, "NUL");
    invalid = original; invalid.push_back(static_cast<char>(0xc0)); invalid.push_back(static_cast<char>(0xaf));
    write(manifest, invalid);
    rejects([&] { (void)refresh_project_snapshot(base, &statistics); }, "UTF-8");
    write(manifest, original + "#" + std::string(64 * 1024, 'x'));
    rejects([&] { (void)refresh_project_snapshot(base, &statistics); }, "64 KiB");
    write(manifest, original);
    // project.toml lists every file, so it has no size bound; a partition does.
    const auto sections = root / "sections.csv"; const auto sections_text = read(sections);
    write(sections, std::string(512 * 1024 + 1, 'x'));
    rejects([&] { (void)refresh_project_snapshot(base, &statistics); }, "512 KiB");
    write(sections, sections_text);
    write(manifest, original);
    require(&refresh_project_snapshot(base, &statistics).project() == &base.project()
            && statistics.model_reused && statistics.text_validation_input_bytes == 0
            && statistics.reused_text_bytes == bytes, "Rejected text refresh poisoned subsequent exact-byte reuse");
}

void snapshot_refresh_observation_preserves_locked_enumeration()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    for (unsigned i = 0; i < 24; ++i) fs::create_directories(root / "empty" / std::to_string(i));
    fs::create_directories(root / "out");
    write(root / "out" / "ignored.csv", "not metadata");
    std::vector<fs::path> paths; bool completed = false;
    SnapshotRefreshObserver observer{
        [&](const fs::directory_entry& entry) {
            require(!completed, "Observer retained or invoked after completion"); paths.push_back(detail::logical_path(entry.path()));
        }, [&] { require(!completed, "Traversal completed more than once"); completed = true; }};
    SnapshotRefreshStats statistics; NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "metadata-read") require(completed, "Controlled read preceded preflight completion");
    };
    const auto same = refresh_project_snapshot(base, &statistics, &control, observer);
    require(completed && &same.project() == &base.project() && statistics.model_reused, "Observed refresh lost exact-byte reuse");
    require(paths.size() > 24 && statistics.preflight_paths_visited == paths.size()
        && statistics.metadata_paths_visited == paths.size(), "Independent preflight/locked traversal counters differ");
    require(std::ranges::none_of(paths, [&](const auto& p) { return p.lexically_relative(root).begin()->string() == "out"; }),
        "Observer included ignored subtree");
    // Fault injection models an uncooperating external writer after preflight.
    // Never substitute the observed inventory for the subsequent locked read.
    bool injected = false; completed = false; paths.clear();
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "metadata-read" && !injected) {
            require(completed, "External-write gate preceded preflight");
            write(root / "foreign.csv", "unexpected metadata\n"); injected = true;
        }
    };
    rejects([&] { (void)refresh_project_snapshot(base, &statistics, &control, observer); }, "unrecognized metadata path");
    require(injected && base.project().files == same.project().files, "External membership test changed the retained snapshot");
    fs::remove(root / "foreign.csv");
    require(&refresh_project_snapshot(base).project() == &base.project(), "Observed failure leaked the native lock");
}

void snapshot_refresh_cancellation_preserves_recovery_and_inputs()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    for (const auto phase : {"metadata-read", "metadata-hash", "metadata-parse", "check-structure"}) {
        auto changed = base.project().files.at("project.toml") + "# changed metadata\n";
        write(root / "project.toml", changed);
        std::stop_source stop; NativeTaskControl control; control.stop_token = stop.get_token();
        bool observed = false, publishing = false;
        control.progress = [&](const NativeTaskProgress& p) {
            if (p.phase == phase && (p.completed > 0 || p.phase == "check-structure")) { observed = true; stop.request_stop(); }
        };
        control.publishing = [&] { publishing = true; };
        bool cancelled = false;
        try { (void)refresh_project_snapshot(base, nullptr, &control); } catch (const TaskCancelled&) { cancelled = true; }
        require(cancelled && observed && !publishing, "Refresh cancellation missed its requested phase or entered client publication");
        require(read(root / "project.toml") == changed && base.project().name == "Synthetic project", "Cancelled read altered disk or retained model");
    }
    for (const auto& [path, bytes] : base.project().files) write(root / path, bytes);
    auto draft = base.project(); draft.name = "Recovery before cancel";
    const auto committed = commit_project_changes(base, prepare_project_changes(base, draft, "Cancel boundary recovery"));
    const auto state = root / ".local" / "diffzilla", pending = state / "pending";
    for (const auto& [path, bytes] : base.project().files) write(root / path, bytes);
    fs::copy(state / "history" / committed.change_id, pending, fs::copy_options::recursive);
    std::stop_source stop; stop.request_stop(); NativeTaskControl control; control.stop_token = stop.get_token();
    bool cancelled = false;
    try { (void)refresh_project_snapshot(base, nullptr, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && fs::exists(pending), "Pre-admission cancellation entered recovery");
    bool observation_complete = false; SnapshotRefreshStats refused_statistics;
    SnapshotRefreshObserver refusing{
        [](const fs::directory_entry&) { throw ValidationError("preflight observer refusal"); },
        [&] { observation_complete = true; }};
    rejects([&] { (void)refresh_project_snapshot(base, &refused_statistics, nullptr, refusing); }, "preflight observer refusal");
    require(!observation_complete && fs::exists(pending) && refused_statistics.files_read == 0,
        "Observer refusal admitted recovery or completed its partial inventory");
    std::stop_source traversing; control.stop_token = traversing.get_token();
    bool admission_observed = false;
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "transaction-preflight" && p.completed >= 1) {
            admission_observed = true; traversing.request_stop();
        }
    };
    cancelled = false;
    try { (void)refresh_project_snapshot(base, nullptr, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && admission_observed && fs::exists(pending), "Traversal cancellation changed the pending save");
    for (const auto& [path, bytes] : base.project().files)
        require(read(root / path) == bytes, "Cancelled admission changed public metadata");
    require(base.project().name == "Synthetic project", "Cancelled admission changed the retained model");
    std::stop_source admitted; control.stop_token = admitted.get_token();
    control.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "metadata-read") {
            // A read lays the pending save over the files and writes nothing; the next save finishes it.
            require(fs::exists(pending) && read(root / "project.toml") == base.project().files.at("project.toml"),
                    "A read wrote the pending save");
            admitted.request_stop();
        }
    };
    cancelled = false;
    try { (void)refresh_project_snapshot(base, nullptr, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && fs::exists(pending), "Admitted cancellation changed the pending save");
    const auto fresh = refresh_project_snapshot(committed.snapshot);
    require(&fresh.project() == &committed.snapshot.project() && fs::exists(pending),
            "Cancelled refresh poisoned a fresh read or leaked the root lock");
}

void snapshot_refresh_preserves_lock_and_recovery()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    {
        detail::ProjectTransaction owner(root, [&] { return base.project().files.materialize(); }, [](const auto&) {});
        rejects([&] { (void)refresh_project_snapshot(base); }, "project is busy");
    }
    auto draft = base.project(); draft.name = "Recovered refresh";
    const auto committed = commit_project_changes(base, prepare_project_changes(base, draft, "Refresh recovery"));
    const auto state = root / ".local" / "diffzilla";
    const auto history = state / "history" / committed.change_id, pending = state / "pending";
    fs::copy(history, pending, fs::copy_options::recursive);
    // A refresh reads the project as the pending save leaves it and writes nothing (C11); the next save finishes it.
    const auto same = refresh_project_snapshot(committed.snapshot);
    require(fs::exists(pending), "A refresh wrote the pending save");
    require(&same.project() == &committed.snapshot.project(), "Overlaid identical bytes rebuilt the model");
    fs::remove_all(pending);
    for (const auto& [path, bytes] : base.project().files) write(root / path, bytes);
    fs::copy(history, pending, fs::copy_options::recursive);
    const auto recovered = refresh_project_snapshot(base);
    require(fs::exists(pending) && recovered.project().files == committed.snapshot.project().files,
            "Refresh did not read a valid pending save forward");
    require(read(root / "project.toml") == base.project().files.at("project.toml"), "A refresh wrote the pending save");
    require(&recovered.project() != &base.project(), "Overlaid changed bytes reused the stale model");
    fs::remove_all(pending);
    fs::copy(history, pending, fs::copy_options::recursive);
    const auto blob = pending / "after" / "0.bin"; const auto backup = read(blob);
    write(blob, backup + "corrupt");
    rejects([&] { (void)refresh_project_snapshot(committed.snapshot); }, "journal backup or staged bytes differ");
    require(fs::exists(pending), "Rejected recovery discarded its pending journal");
    write(blob, backup);
    require(&refresh_project_snapshot(committed.snapshot).project() == &committed.snapshot.project()
            && fs::exists(pending), "Repaired journal was not read over the old files");
}

void snapshot_and_editable_draft_are_separate()
{
    Temporary temporary;
    save_project_new(fixture(), temporary.path / "original");
    const auto snapshot = load_project_snapshot(temporary.path / "original");
    const auto original_name = snapshot.project().symbols.front().name;
    Project draft = snapshot.project();
    draft.symbols.front().name = "changed_in_draft";
    require(snapshot.project().symbols.front().name == original_name, "draft edit changed immutable snapshot");
    save_project_new(draft, temporary.path / "edited");
    const auto reloaded = load_project_snapshot(temporary.path / "edited");
    require(reloaded.project().symbols.front().name == "changed_in_draft", "saved draft edit was lost");
    require(reloaded.project().digest != snapshot.project().digest, "edited draft kept stale snapshot digest");
    auto copied = snapshot;
    require(&copied.project() == &snapshot.project(), "snapshot copy duplicated immutable data");
    const auto moved = std::move(copied);
    require(&moved.project() == &snapshot.project(), "snapshot move changed immutable data");
    rejects([&] { copied.project(); }, "moved-from project snapshot");
    rejects([&] { save_reference(copied, snapshot.project().references.front()); }, "moved-from project snapshot");
    copied = snapshot;
    require(&copied.project() == &snapshot.project(), "moved-from snapshot could not be reassigned");
    auto assigned = snapshot;
    assigned = reloaded;
    require(assigned.project().files == reloaded.project().files
            && assigned.project().digest == reloaded.project().digest, "copy assignment mixed snapshot state");
    auto replacement = snapshot;
    assigned = std::move(replacement);
    rejects([&] { replacement.project(); }, "moved-from project snapshot");
    require(assigned.project().files == snapshot.project().files
            && assigned.project().digest == snapshot.project().digest, "move assignment mixed snapshot state");
    require(load_project(snapshot.project().root).files == snapshot.project().files, "saving a draft modified source files");
}

void reference_persistence_only_accepts_rebinding()
{
    Temporary temporary;
    save_project_new(fixture(), temporary.path / "project");
    const auto snapshot = load_project_snapshot(temporary.path / "project");
    const auto original = snapshot.project().references.front();
    const std::vector<std::function<void(ProjectReference&)>> edits{
        [](auto& reference) { reference.source.value += 0x40000; },
        [](auto& reference) { reference.contribution_id = "bss-id"; },
        [](auto& reference) { reference.kind = RelocationKind::Rel32; },
        [](auto& reference) { reference.observed_target = Rva{0x7777}; },
        [](auto& reference) { reference.state = ReferenceState::Rejected; },
        [](auto& reference) { reference.provenance = "source-id:6"; },
        [](auto& reference) { reference.file = "relocs/40000-80000.csv"; },
        [](auto& reference) { ++reference.line; },
    };
    for (const auto& edit : edits) {
        auto changed = original;
        edit(changed);
        rejects([&] { save_reference(snapshot, changed); }, "only change target, addend and alias");
    }
    auto changed = rebind_project_reference(snapshot.project(), original.id, "anchor:bss-id");
    ++changed.addend;
    rejects([&] { save_reference(snapshot, changed); }, "leave the destination address unchanged");
    changed = original;
    ++changed.addend;
    rejects([&] { save_reference(snapshot, changed); }, "leave the destination address unchanged");
    changed.id = "missing-reference";
    rejects([&] { save_reference(snapshot, changed); }, "does not exist");
    require(load_project(snapshot.project().root).files == snapshot.project().files, "rejected edits modified metadata");
}

void unresolved_reference_noop_is_preserved()
{
    Temporary temporary;
    auto project = fixture();
    project.references.push_back({"reference-c", "code-id", Rva{0x1008}, RelocationKind::Rel32,
                                  "external-symbol", 0, std::nullopt, ReferenceState::Unresolved, "", "", 0});
    save_project_new(project, temporary.path / "project");
    const auto snapshot = load_project_snapshot(temporary.path / "project");
    const auto reference = std::ranges::find(snapshot.project().references, "reference-c", &ProjectReference::id);
    save_reference(snapshot, *reference);
    require(load_project(snapshot.project().root).files == snapshot.project().files, "unresolved no-op changed metadata");
}

void malformed_schema_and_duplicate_ids()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    auto project = load_project(root);
    const auto original = project.files.at("project.toml");
    write(root / "project.toml", original + "\nunknown_field = true\n");
    rejects([&] { load_project(root); }, "unknown TOML field");
    write(root / "project.toml", original);
    const auto sections = project.files.at("sections.csv");
    write(root / "sections.csv", "wrong,name,start,end\nx,y,0x1000,0x2000\n");
    rejects([&] { load_project(root); }, "header");
    write(root / "sections.csv", sections);
    const auto symbol_file = std::ranges::find_if(project.files, [](const auto& pair) {
        return pair.first.starts_with("symbols/") && pair.second.find("code-symbol") != std::string::npos;
    });
    const auto csv = parse_csv(symbol_file->second);
    write(root / symbol_file->first, write_csv(csv.front(), {csv[1], csv[1]}));
    rejects([&] { load_project(root); }, "duplicate");
    write(root / symbol_file->first, symbol_file->second);
    write(root / "modules/custom-placement.toml", "id = 'module-id'\nname = 'module'\nobject_path = '../escape.obj'\n");
    rejects([&] { load_project(root); }, "relative path");
    write(root / "modules/custom-placement.toml", project.files.at("modules/custom-placement.toml"));
    write(root / "types/original.toml", "[types.type-a]\nkind = 'opaque'\nname = \"bad\\nname\"\n");
    rejects([&] { load_project(root); }, "line break");
    write(root / "types/original.toml", project.files.at("types/original.toml"));
    auto collision = fixture();
    collision.types.push_back({"case-collision", "Other", 1, 1, "types/ORIGINAL.toml"});
    rejects([&] { save_project_new(collision, temporary.path / "case-collision"); }, "collide on Windows");
    require(!fs::exists(temporary.path / "case-collision"), "path collision published output");
    write(root / "unexpected.toml", "value = 1\n");
    rejects([&] { load_project(root); }, "metadata path");
}

// Record schema and generic features are derived, not stored in project.toml.
void revision_one_manifest_derives_schema_and_features()
{
    Temporary temporary;
    auto project = fixture();
    // In-memory claims with no records behind them are not stored.
    project.schema_version = 3;
    project.required_features.emplace("function-owned-switch-storage", 2);
    save_project_new(project, temporary.path / "plain");
    auto loaded = load_project(temporary.path / "plain");
    const auto manifest = loaded.files.at("project.toml");
    require(manifest.starts_with("format = \"diffzilla-project\"\nrevision = 2\n"), "manifest does not name its format first");
    require(manifest.find("schema_version") == std::string::npos && manifest.find("required_features") == std::string::npos,
            "manifest stored a schema or a feature table");
    require(loaded.schema_version == 1 && loaded.required_features.empty(), "a project with no feature records derived some");

    // An absolute symbol is a record that needs a feature, and loading derives it.
    project.symbols.push_back({"absolute-symbol", "_absolute", "", "", std::nullopt, SymbolBinding::External, SymbolKind::Data,
                               std::nullopt, "", "", "", 0x1234});
    // A model built in code derives its own state, as loading and editing do.
    derive_format_state(project);
    save_project_new(project, temporary.path / "absolute");
    loaded = load_project(temporary.path / "absolute");
    require(loaded.schema_version == 3
                && loaded.required_features == std::map<std::string, unsigned>{{"absolute-references", 1}},
            "absolute value did not derive its feature");
    require(loaded.files.at("project.toml").find("required_features") == std::string::npos, "derived feature was stored");
    require(derived_required_features(loaded) == loaded.required_features, "the derivation disagrees with loading");

    // A no-op save keeps the manifest's spelling, comments included.
    write(loaded.root / "project.toml", "# Keep this comment.\n" + loaded.files.at("project.toml"));
    loaded = load_project(loaded.root);
    save_project_new(loaded, temporary.path / "absolute-copy");
    require(load_project(temporary.path / "absolute-copy").files == loaded.files, "manifest changed on no-op save");
}

constexpr std::string_view relocation_version_line = "relocation_targets_version = 1\n";

void relocation_targets_version_follows_saved_records()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    auto project = fixture();
    project.symbols.push_back({"absolute", "_absolute", "", "", std::nullopt, SymbolBinding::External,
                               SymbolKind::Data, std::nullopt, "", "", "", 0x1234});
    project.references.push_back({"fixed", "code-id", Rva{0x1008}, RelocationKind::Dir32, "absolute", 0,
                                  std::nullopt, ReferenceState::Accepted, "", "", 0, 0x1234});
    project.references.push_back({"dangling", "code-id", Rva{0x100c}, RelocationKind::Dir32, "gone"});
    project.references.push_back({"struck", "code-id", Rva{0x1010}, RelocationKind::Dir32, "", 0,
                                  std::nullopt, ReferenceState::Rejected});
    derive_format_state(project);
    save_project_new(project, root);
    const auto manifest_path = root / "project.toml";
    const auto plain = read(manifest_path);
    require(plain.find(relocation_version_line) == plain.npos, "A non-qualifying row added the marker");
    const auto annotated = "# Unchanged spelling\n" + plain;
    write(manifest_path, annotated);
    auto base = load_project_snapshot(root);
    require(prepare_project_changes(base, base.project(), "Save unchanged mapping").empty(), "An unaffected manifest changed");
    require(read(manifest_path) == annotated, "Preparing a save rewrote the manifest");

    const auto save = [&](auto change, bool marked, bool manifest_changed) {
        auto edited = base.project();
        change(edited.references);
        auto changes = prepare_project_changes(base, edited, "Change relocations");
        require(std::ranges::any_of(changes.files(), [](const auto& file) { return file.path.starts_with("relocs/"); }),
                "Relocation changes were not prepared");
        require((std::ranges::find(changes.files(), "project.toml", &ProjectFileChange::path) != changes.files().end())
                    == manifest_changed,
                "Manifest and relocation changes were not prepared together");
        const auto saved = commit_project_changes(base, changes);
        base = load_project_snapshot(root);
        require(base.project().digest == saved.snapshot.project().digest, "Published files differ from the prepared save");
        const auto& manifest = base.project().files.at("project.toml");
        require((manifest.find(relocation_version_line) != manifest.npos) == marked, "Incorrect relocation marker");
    };
    const auto field = [](auto& rows, std::string_view id) -> ProjectReference& {
        return *std::ranges::find(rows, id, &ProjectReference::id);
    };
    save([&](auto& rows) { field(rows, "reference-a").target_id.clear(); }, true, true);
    save([&](auto& rows) { field(rows, "fixed").target_id.clear(); }, true, false);
    save([&](auto& rows) { field(rows, "reference-a").target_id = "data-symbol"; }, true, false);
    save([&](auto& rows) { field(rows, "fixed").target_id = "absolute"; }, false, true);
    require(read(manifest_path) == annotated, "Removing the marker changed unrelated manifest bytes");
    save([&](auto& rows) { field(rows, "reference-a").target_id.clear(); }, true, true);
    save([](auto& rows) { std::erase_if(rows, [](const auto& row) { return row.id == "reference-a"; }); }, false, true);
    write(manifest_path, "   'relocation_targets_version' = 0x1 # Preserve this note\n" + annotated);
    const auto stale_key = load_project_snapshot(root);
    const auto id = save_reference(stale_key, stale_key.project().references.front());
    require(!id.empty() && read(manifest_path) == "    # Preserve this note\n" + annotated,
            "Removing an unnecessary marker changed its inline comment or other manifest bytes");
}

void relocation_targets_version_legacy_and_targeted_saves()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    auto project = fixture();
    project.references.front().target_id.clear();
    save_project_new(project, root);
    const auto manifest_path = root / "project.toml";
    const auto marked = read(manifest_path);
    const auto at = marked.find(relocation_version_line);
    require(at != marked.npos, "Creating a project omitted the required marker");
    const auto current = load_project_snapshot(root);
    const auto& loaded = current.project();
    require(loaded.references.front().state == ReferenceState::Accepted && loaded.references.front().target_id.empty(),
            "The targetless relocation did not round trip");
    require(loaded.schema_version == 1 && loaded.required_features.empty(), "The marker changed generic format state");
    require(ProjectEditor(current).prepare_save("Save marked mapping").empty(), "Saving a marked mapping rewrites it");
    auto unmarked = marked;
    unmarked.erase(at, relocation_version_line.size());
    constexpr std::string_view revision = "revision = 2";
    unmarked.replace(unmarked.find(revision), revision.size(), "'revision'\t= +2 # This spelling is intentional");
    constexpr std::string_view image_name = "Synthetic image";
    unmarked.replace(unmarked.find(image_name), image_name.size(), "Synthetic relocation_targets_version = 2");
    unmarked.insert(0, "# relocation_targets_version = 2 is not a key\n");
    unmarked += "# relocation_targets_version = 3 is inside the image table"; // No final newline.
    auto marked_legacy = unmarked;
    marked_legacy.insert(unmarked.find('\n', unmarked.find("'revision'")) + 1, relocation_version_line);
    write(manifest_path, unmarked);
    const auto legacy = load_project_snapshot(root);
    const auto legacy_files = legacy.project().files;
    ProjectEditor editor(legacy);
    const auto changes = editor.prepare_save("Save unchanged legacy mapping");
    require(detail::same_scan_mapping(changes) && changes.files().size() == 1 && changes.files().front().path == "project.toml",
            "An unchanged legacy mapping did not prepare a marker-only save");
    auto renamed = legacy.project();
    renamed.name = "Changed project name";
    require(!detail::same_scan_mapping(prepare_project_changes(legacy, renamed, "Change name and add marker")),
            "A manifest edit other than the marker was accepted as unchanged scan input");
    require(read(manifest_path) == unmarked, "Opening or preparing a save migrated the manifest on disk");
    const auto saved = commit_project_changes(legacy, changes);
    require(read(manifest_path) == marked_legacy, "Adding the marker changed unrelated manifest bytes");
    const auto receipt = read_project_changes(saved.snapshot, saved.change_id);
    const auto reversed = commit_project_changes(saved.snapshot, reverse_project_changes(receipt));
    require(reversed.snapshot.project().files == legacy_files && reversed.snapshot.project().digest == legacy.project().digest,
            "A reversal did not restore the exact legacy snapshot");

    const auto targeted_id = save_reference(reversed.snapshot, reversed.snapshot.project().references.front());
    require(!targeted_id.empty(), "An unchanged targeted save missed the marker");
    const auto targeted = load_project_snapshot(root);
    const auto targeted_receipt = read_project_changes(targeted, targeted_id);
    require(targeted_receipt.files().size() == 1 && read(manifest_path) == marked_legacy,
            "An unchanged targeted save changed more than the manifest");
    const auto restored = commit_project_changes(targeted, reverse_project_changes(targeted_receipt)).snapshot;
    const auto rebound = rebind_project_reference(restored.project(), "reference-b", "data-symbol");
    const auto rebind_id = save_reference(restored, rebound);
    const auto rebound_base = load_project_snapshot(root);
    const auto rebind_receipt = read_project_changes(rebound_base, rebind_id);
    require(rebind_receipt.files().size() == 2 && read(manifest_path) == marked_legacy,
            "The targeted save did not publish the row and marker in one receipt");
    const auto rebound_again = rebind_project_reference(rebound_base.project(), "reference-b", "anchor:bss-id");
    const auto next_id = save_reference(rebound_base, rebound_again);
    require(read_project_changes(load_project_snapshot(root), next_id).files().size() == 1 && read(manifest_path) == marked_legacy,
            "A targeted save rewrote a manifest with the right marker");
}

void relocation_targets_version_recovers_interrupted_save()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto base = load_project_snapshot(root);
    auto draft = base.project();
    draft.references.front().target_id.clear();
    const auto changes = prepare_project_changes(base, draft, "Save relocation without a target");
    const auto& before = base.project().files;
    auto after = before.materialize();
    std::vector<detail::FileChange> files;
    for (const auto& change : changes.files()) {
        require(change.before && change.after, "The fixture change must not create or remove partitions");
        after.at(change.path) = *change.after;
        files.push_back({change.path, change.before, change.after});
    }
    require(files.size() == 2 && files.front().path == "project.toml", "The marker and relocation need one transaction");
    const auto read_files = [&] {
        auto current = before.materialize();
        for (auto& [path, bytes] : current) bytes = read(root / path);
        return current;
    };
    {
        detail::ProjectTransaction transaction(root, read_files, [&](const auto& actual) {
            require(actual == before.view() || actual == after, "Transaction tried to validate a half-published mapping");
        }, [](detail::TransactionPoint point, std::size_t index) {
            if ((point == detail::TransactionPoint::FileApplied && index == 0)
                || point == detail::TransactionPoint::RollbackPrepared)
                throw std::runtime_error("injected interruption");
        });
        rejects([&] { transaction.commit(changes.before_digest(), changes.after_digest(), files); },
                "pending transaction requires recovery");
    }
    const auto partial = read_files();
    require(partial.at("project.toml") == after.at("project.toml")
            && partial.at(files.back().path) == before.at(files.back().path), "Injection did not interrupt after the manifest");
    require(load_project_snapshot(root).project().files == before && read_files() == partial,
            "A read did not show the exact rollback snapshot, or changed the on-disk bytes");
    require(recover_project(root) == "Recovered interrupted rollback" && read_files() == before.view(),
            "Recovery did not restore both files exactly");
    require(commit_project_changes(base, changes).snapshot.project().files.view() == after && read_files() == after,
            "The next save did not publish the exact two-file result");
}

void old_and_unknown_manifests_are_refused()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto manifest = read(root / "project.toml");
    const auto body = manifest.substr(std::string("format = \"diffzilla-project\"\nrevision = 2\n").size());
    for (const auto version : {1, 2, 3}) {
        write(root / "project.toml", "schema_version = " + std::to_string(version) + "\n" + body);
        rejects([&] { load_project(root); }, "saved in an older project format (schema " + std::to_string(version)
                                                 + ") that this program no longer reads");
    }
    write(root / "project.toml", "schema_version = 3\n" + body + "\n[required_features]\nabsolute-references = 1\n");
    rejects([&] { load_project(root); }, "older project format (schema 3) that this program no longer reads");
    const std::vector<std::pair<std::string, std::string>> invalid{
        {manifest + "\n[required_features]\nabsolute-references = 1\n", "unknown TOML field"},
        {"relocation_targets_version = 2\n" + manifest, "project.toml: Relocations without targets need a newer diffzilla"},
        {"relocation_targets_version = true\n" + manifest, "non-integer TOML field: relocation_targets_version"},
        {"format = \"diffzilla-project\"\nrevision = 3\n" + body, "revision 3 needs a newer diffzilla"},
        {"format = \"diffzilla-project\"\nrevision = 1\n" + body,
         "this project was saved in an older project format (revision 1) that this program no longer reads"},
        {"format = \"diffzilla-project\"\nrevision = 0\n" + body, "revision 0 is not known"},
        {"format = \"diffzilla-project\"\nrevision = '2'\n" + body, "non-integer TOML field"},
        {"format = \"diffzilla-project\"\n" + body, "revision"},
        {"format = \"other-project\"\nrevision = 2\n" + body, "not a diffzilla project"},
        {"revision = 2\n" + body, "format"},
        {"schema_version = 3\n" + manifest, "unknown TOML field"},
    };
    for (const auto& [text, diagnostic] : invalid) {
        write(root / "project.toml", text);
        rejects([&] { load_project(root); }, diagnostic);
    }
}

void old_id_prefix_shards_are_refused_by_name()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto path = root / "aliases" / "idrange-00000000-100000000.csv";
    const auto bytes = read(path);
    fs::remove(path);
    unlist(root, "aliases/idrange-00000000-100000000.csv");
    write(root / "aliases" / "ids-ab.csv", bytes);
    rejects([&] { load_project(root); }, "aliases/ids-ab.csv is an old ID-prefix shard, which revision 2 does not read");
    fs::remove(root / "aliases" / "ids-ab.csv");
    write(root / "aliases" / "other.csv", bytes);
    rejects([&] { load_project(root); }, "invalid partition filename");
}

// Switch evidence derives its feature, so a malformed record is refused for what is wrong with it.
void switch_evidence_derives_its_feature()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto loaded = load_project(root);
    const auto evidence = std::ranges::find_if(loaded.extra_tables, [](const auto& table) {
        return table.path.starts_with("evidence/");
    });
    auto rows = evidence->rows;
    rows.front()[1] = "function-owned-switch-storage-v2";
    rows.front()[2] = "code-symbol";
    rows.front()[5] = "{}";
    write(root / evidence->path, write_csv(evidence->header, rows));
    rejects([&] { load_project(root); }, "missing owner envelope fields");
    auto scoped = loaded;
    scoped.modules.push_back({"unrelated-module", "unrelated", "unrelated.obj"});
    auto scoped_evidence = std::ranges::find_if(scoped.extra_tables, [](const auto& table) {
        return table.path.starts_with("evidence/");
    });
    scoped_evidence->rows = rows;
    derive_format_state(scoped);
    require(scoped.schema_version == 3 && scoped.required_features.at("function-owned-switch-storage") == 2,
            "switch evidence did not derive its feature");
    rejects([&] { function_switch_storage(scoped, nullptr, "unrelated-module"); }, "missing owner envelope fields");
    rows.front()[1] = "function-owned-switch-storage-v9";
    write(root / evidence->path, write_csv(evidence->header, rows));
    rejects([&] { load_project(root); }, "version");
    scoped_evidence->rows = rows;
    derive_format_state(scoped);
    rejects([&] { function_switch_storage(scoped, nullptr, "unrelated-module"); }, "version");
}

void schema3_retains_all_fold_families()
{
    Temporary temporary;
    auto project = fixture();
    project.schema_version = 3;
    project.required_features.emplace("function-owned-switch-storage", 2);
    project.fold_groups.push_back({"fold-group", "code-symbol", "code-id", Rva{0x1000}, 16, "evidence-id"});
    project.fold_members.push_back({"fold-member", "fold-group", "entry-declaration", "_logical_entry", "",
        SymbolBinding::External, 16, NameEvidence::Documented, DeclarationStatus::Reviewed, "evidence-id"});
    project.comparison_units.push_back({"comparison-unit", "module-id", "logical", "logical.obj", "logical.cpp"});
    project.fold_emissions.push_back({"fold-emission", "fold-member", "comparison-unit"});
    project.references.push_back({"fold-reference", "code-id", Rva{0x1008}, RelocationKind::Dir32,
        "code-symbol", 4, Rva{0x1004}, ReferenceState::Accepted});
    project.fold_choices.push_back({"fold-choice", "fold-reference", "comparison-unit", FoldSourceContext::Canonical,
        "", "fold-member", "evidence-id"});
    save_project_new(project, temporary.path / "original");
    const auto loaded = load_project(temporary.path / "original");
    require(loaded.fold_groups == project.fold_groups && loaded.fold_members == project.fold_members
            && loaded.comparison_units == project.comparison_units && loaded.fold_emissions == project.fold_emissions
            && loaded.fold_choices == project.fold_choices, "schema3 serialization lost fold records");
    save_project_new(loaded, temporary.path / "copy");
    require(load_project(temporary.path / "copy").files == loaded.files, "schema3 folds changed on no-op save");
    save_project_new(loaded, temporary.path / "repacked", true);
    const auto repacked = load_project(temporary.path / "repacked");
    require(repacked.fold_groups == loaded.fold_groups && repacked.fold_members == loaded.fold_members
            && repacked.comparison_units == loaded.comparison_units && repacked.fold_emissions == loaded.fold_emissions
            && repacked.fold_choices == loaded.fold_choices && repacked.required_features == loaded.required_features,
            "schema3 repack lost folds or required features");
}

void dense_partition_local_overflow()
{
    Temporary temporary;
    auto initial = fixture();
    initial.image.image_size = 0x100000;
    initial.sections.front().end = 0x100000;
    initial.contributions.push_back({"far-contribution", "module-id", "section-id", Rva{0x80000},
                                     16, SectionKind::Data, 4, false, ""});
    initial.symbols.push_back({"far-symbol", "_far", "", "far-contribution", Rva{0x80000},
                              SymbolBinding::External, SymbolKind::Data, 4, "", "", ""});
    save_project_new(initial, temporary.path / "original");
    auto project = load_project(temporary.path / "original");
    require(project.files.contains("symbols/0-40000.csv"), "fresh dense bucket is not 256 KiB");
    for (unsigned index = 0; index < 1600; ++index) {
        project.symbols.push_back({"growing-symbol-" + std::to_string(index), std::string(350, 'x') + std::to_string(index),
            "", "code-id", Rva{0x1000 + index * 128}, SymbolBinding::Local, SymbolKind::Data, std::nullopt, "", "", ""});
    }
    save_project_new(project, temporary.path / "grown");
    const auto grown = load_project(temporary.path / "grown");
    require(!grown.files.contains("symbols/0-40000.csv"), "overflowing interval was not subdivided");
    require(grown.files.contains("symbols/0-20000.csv") && grown.files.contains("symbols/20000-40000.csv"), "expected local interval children missing");
    require(grown.files.at("symbols/80000-c0000.csv") == project.files.at("symbols/80000-c0000.csv"), "unrelated interval rewritten");
    save_project_new(grown, temporary.path / "again");
    require(load_project(temporary.path / "again").files == grown.files, "split placement changed on no-op save");
}


void a_reference_edit_that_outgrows_its_full_file_still_saves()
{
    Temporary temporary;
    auto project = fixture();
    for (unsigned index = 0; index < 460; ++index)
        project.references.push_back({std::string(1000, 'p') + std::to_string(index), "code-id", Rva{0x1008 + index * 8}, RelocationKind::Dir32,
                                      "data-symbol", 0, Rva{0x3000}});
    save_project_new(project, temporary.path / "measured");
    const auto measured = load_project(temporary.path / "measured");
    require(measured.references.front().file == measured.references.back().file, "fixture spread over several files");
    // Pad one row so the file is exactly full.
    const auto spare = 512 * 1024 - measured.files.at(measured.references.front().file).size();
    project.references.back().id += std::string(spare, 'p');
    save_project_new(project, temporary.path / "project");
    const auto loaded = load_project_snapshot(temporary.path / "project");
    const auto& snapshot = loaded.project();
    const auto& full = snapshot.files.at(snapshot.references.front().file);
    require(full.size() == 512 * 1024, "file isn't exactly full");
    auto rebound = rebind_project_reference(snapshot, "reference-a", "anchor:bss-id");
    save_reference(loaded, rebound);
    const auto saved = load_project(temporary.path / "project");
    require(saved.references.size() == snapshot.references.size(), "edit lost references");
    const auto changed = std::ranges::find(saved.references, "reference-a", &ProjectReference::id);
    require(changed->target_id == "anchor:bss-id" && changed->addend == rebound.addend, "edit wasn't saved");
    const auto files_of = [](const Project& value) {
        return std::ranges::count_if(value.files, [](const auto& file) { return file.first.starts_with("relocs/"); });
    };
    require(files_of(saved) > files_of(snapshot), "full file wasn't split");
    for (const auto& [path, bytes] : saved.files) require(bytes.size() <= 512 * 1024, "a metadata file is over budget");
}

void type_bundle_local_overflow()
{
    Temporary temporary;
    auto initial = fixture();
    initial.types.push_back({"untouched-type", "Keep", 1, 1, "types/untouched.toml"});
    save_project_new(initial, temporary.path / "original");
    auto project = load_project(temporary.path / "original");
    for (unsigned index = 0; index < 2400; ++index) {
        project.types.push_back({"growing-type-" + std::to_string(index), std::string(220, 'x'), 1,
                                 std::nullopt, "types/original.toml"});
    }
    save_project_new(project, temporary.path / "grown");
    const auto grown = load_project(temporary.path / "grown");
    require(grown.types.size() == 2403 && grown.files.contains("types/original.toml"), "type subdivision lost records or original bundle");
    require(grown.files.at("types/untouched.toml") == project.files.at("types/untouched.toml"), "unrelated type bundle changed");
    require(std::ranges::count_if(grown.files, [](const auto& pair) { return pair.first.starts_with("types/"); }) > 2, "type bundle was not subdivided");
    save_project_new(grown, temporary.path / "again");
    require(load_project(temporary.path / "again").files == grown.files, "type subdivisions changed on no-op save");
}

void unsplittable_records_do_not_publish()
{
    Temporary temporary;
    auto project = fixture();
    for (unsigned index = 0; index < 180; ++index) {
        project.symbols.push_back({"same-address-" + std::to_string(index), std::string(3000, 'x'), "",
            "code-id", Rva{0x1000}, SymbolBinding::Local, SymbolKind::Data, std::nullopt, "", "", ""});
    }
    rejects([&] { save_project_new(project, temporary.path / "rejected"); }, "unsplittable");
    require(!fs::exists(temporary.path / "rejected"), "failed save published a partial project");
    require(fs::is_empty(temporary.path), "failed save leaked staging files");
}

Project legacy_fixture()
{
    auto project = fixture();
    auto files = project.files.materialize();
    const std::vector<std::string> contributions{"id","module","section","rva","size","kind","alignment","comdat","provenance"};
    const std::vector<std::string> symbols{"id","name","display_name","contribution","rva","binding","kind","size","type","catalog","provenance"};
    const std::vector<std::string> references{"id","contribution","source","kind","target","addend","observed_target","state","provenance"};
    for (const auto path : {"contribs/1000-2000.csv", "contribs/3000-4000.csv"}) {
        files[path] = write_csv(contributions, {});
    }
    for (const auto path : {"symbols/1000-2000.csv", "symbols/3000-4000.csv"}) {
        files[path] = write_csv(symbols, {});
    }
    files[narrow_symbol_hashes] = write_csv(symbols, {});
    files["relocs/1000-2000.csv"] = write_csv(references, {});
    for (const auto& extra : project.extra_tables) {
        if (extra.path != "sources.csv") files[extra.path] = write_csv(extra.header, {});
    }
    project.files = files;
    return project;
}

std::map<std::string, std::vector<std::vector<std::string>>> table_values(const Project& project)
{
    std::map<std::string, std::vector<std::vector<std::string>>> values;
    for (const auto& [path, bytes] : project.files) {
        if (!path.ends_with(".csv")) continue;
        const auto slash = path.find('/');
        const auto kind = slash == path.npos ? path.substr(0, path.size() - 4) : path.substr(0, slash);
        const auto rows = parse_csv(bytes);
        auto& group = values[kind];
        group.insert(group.end(), rows.begin() + 1, rows.end());
    }
    for (auto& [kind, group] : values) {
        (void)kind;
        std::ranges::sort(group);
    }
    return values;
}

void legacy_preservation_and_explicit_repack()
{
    Temporary temporary;
    save_project_new(legacy_fixture(), temporary.path / "legacy");
    auto legacy = load_project(temporary.path / "legacy");
    require(legacy.files.contains("symbols/1000-2000.csv")
            && legacy.files.contains(narrow_symbol_hashes), "legacy layout was not retained");
    write(legacy.root / "project.toml", "# Keep manifest formatting.\n" + read(legacy.root / "project.toml"));
    write(legacy.root / "types/original.toml", "# Keep type bundle formatting.\n" + read(legacy.root / "types/original.toml"));
    legacy = load_project(legacy.root);
    save_project_new(legacy, temporary.path / "ordinary");
    require(load_project(temporary.path / "ordinary").files == legacy.files, "ordinary save repacked old files");
    save_project_new(legacy, temporary.path / "repacked", true);
    const auto repacked = load_project(temporary.path / "repacked");
    require(repacked.files.contains("symbols/0-40000.csv")
            && repacked.files.contains("symbols/idrange-00000000-100000000.csv"), "repack did not use coarse defaults");
    require(!repacked.files.contains("symbols/1000-2000.csv")
            && !repacked.files.contains(narrow_symbol_hashes), "repack retained obsolete CSV shards");
    require(repacked.files.size() < legacy.files.size(), "repack did not reduce file count");
    require(table_values(repacked) == table_values(legacy), "repack changed CSV identities or values");
    for (const auto& [path, bytes] : legacy.files) {
        // project.toml lists the files, so it changes with them.
        if ((path.ends_with(".toml") && path != "project.toml") || path == "sections.csv" || path == "sources.csv") {
            require(repacked.files.at(path) == bytes, "repack rewrote a non-sharded file");
        }
    }
    require(repacked.modules.front().file == legacy.modules.front().file, "repack moved module metadata");
    require(repacked.types.front().bundle == legacy.types.front().bundle, "repack moved a type bundle");
    save_project_new(repacked, temporary.path / "repacked-again", true);
    require(load_project(temporary.path / "repacked-again").files == repacked.files, "repack is not deterministic");
}

void module_origin_is_kept_and_defaults_to_object()
{
    Temporary temporary;
    auto project = fixture();
    project.modules.front().origin = ModuleOrigin::Linker;
    project.modules.push_back({"plain-module", "plain", "plain.obj", "modules/plain.toml"});
    save_project_new(project, temporary.path / "project");
    const auto loaded = load_project(temporary.path / "project");
    const auto origin = [&](std::string_view id) { return std::ranges::find(loaded.modules, id, &Module::id)->origin; };
    require(origin("module-id") == ModuleOrigin::Linker && origin("plain-module") == ModuleOrigin::Object, "Module origin was not kept");
    const auto plain = read(temporary.path / "project/modules/plain.toml");
    require(plain.find("origin") == std::string::npos, "An object module's file gained a key it doesn't need");
    const auto placed = temporary.path / "project/modules/custom-placement.toml";
    auto text = read(placed);
    const auto at = text.find("linker");
    require(at != std::string::npos, "A module's origin isn't in its file");
    text.replace(at, 6, "elves!");
    write(placed, text);
    rejects([&] { (void)load_project(temporary.path / "project"); }, "unknown module origin");
}

void hash_intervals_scale_with_rows()
{
    Temporary temporary;
    auto project = fixture();
    auto alias_table = std::ranges::find_if(project.extra_tables, [](const auto& table) {
        return table.path.starts_with("aliases/");
    });
    for (unsigned index = 0; index < 1000; ++index) {
        alias_table->rows.push_back({"observed-alias-" + std::to_string(index), "data-symbol",
                                    "observed_name_" + std::to_string(index), "source-id", "3"});
    }
    for (unsigned index = 0; index < 5000; ++index) {
        project.diagnostics.push_back({Severity::Warning, "bulk-note", "", "",
                                       "Diagnostic " + std::to_string(index)});
    }
    save_project_new(project, temporary.path / "project");
    const auto loaded = load_project(temporary.path / "project");
    const auto aliases = loaded.files.find("aliases/idrange-00000000-100000000.csv");
    require(aliases != loaded.files.end() && parse_csv(aliases->second).size() == 1002,
            "a small auxiliary table was split by ID prefix");
    require(loaded.files.contains("diagnostics/idrange-00000000-80000000.csv")
            && loaded.files.contains("diagnostics/idrange-80000000-100000000.csv"), "row overflow did not split hash interval");
    require(loaded.diagnostics.size() == 5000, "hash interval split lost diagnostics");
    for (const auto& [path, bytes] : loaded.files) {
        require(path.find("/ids-") == std::string::npos, "fresh project used legacy prefix shards");
        require(bytes.size() <= 512 * 1024, "coarse file budget exceeded");
        if (path.ends_with(".csv")) require(parse_csv(bytes).size() <= 4097, "coarse row budget exceeded");
    }
    save_project_new(loaded, temporary.path / "again");
    require(load_project(temporary.path / "again").files == loaded.files, "ordinary save changed hash intervals");
    const auto wrong_path = loaded.root / "aliases/idrange-00000000-80000000.csv";
    fs::rename(loaded.root / aliases->first, wrong_path);
    unlist(loaded.root, aliases->first);
    rejects([&] { load_project(loaded.root); }, "outside its hash interval");
}

// project.toml lists every other mapping file. A listed file that is missing or
// empty is refused by name; an unlisted one is read, and the next save lists it.
void file_list_names_what_is_missing_and_lists_what_is_new()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto loaded = load_project(root);
    const auto manifest = read(root / "project.toml");
    std::vector<std::string> paths;
    for (const auto& [path, bytes] : loaded.files) if (path != "project.toml") paths.push_back(path);
    const auto list = [](const std::vector<std::string>& values) {
        std::string result = "files = [\n";
        for (const auto& value : values) result += "    \"" + value + "\",\n";
        return result + "]\n";
    };
    const auto at = manifest.find(list(paths));
    require(at != std::string::npos, "project.toml does not list every other file, one per line, in path order");
    const auto with_list = [&](const std::string& replacement) {
        return manifest.substr(0, at) + replacement + manifest.substr(at + list(paths).size());
    };

    const auto symbols = *std::ranges::find_if(paths, [](const auto& path) { return path.starts_with("symbols/"); });
    const auto bytes = read(root / symbols);
    fs::remove(root / symbols);
    rejects([&] { (void)load_project(root); }, "1 file project.toml lists is missing: " + symbols);
    write(root / symbols, "");
    rejects([&] { (void)load_project(root); }, symbols);
    write(root / symbols, bytes);

    unlist(root, symbols);
    const auto unlisted = load_project(root);
    require(unlisted.symbols.size() == loaded.symbols.size(), "an unlisted partition was not read");
    save_project_new(unlisted, temporary.path / "relisted");
    require(read(temporary.path / "relisted" / "project.toml") == manifest, "the next save did not list the file again");

    auto swapped = paths;
    std::swap(swapped[0], swapped[1]);
    auto with_self = paths;
    with_self.insert(with_self.begin(), "project.toml");
    for (const auto& [text, why] : std::vector<std::pair<std::string, std::string>>{
             {with_list(""), "no files list"},
             {with_list(list(swapped)), "path order"},
             {with_list(list({paths[0], paths[0]})), "path order"},
             {with_list(list(with_self)), "does not list itself"},
             {with_list(list({"notes/readme.csv"})), "unrecognized metadata path"},
         }) {
        write(root / "project.toml", text);
        rejects([&] { (void)load_project(root); }, why);
    }
    write(root / "project.toml", manifest);
    require(load_project(root).files == loaded.files, "the restored project did not load as saved");
}

void overlapping_id_ranges_are_rejected()
{
    Temporary temporary;
    auto project = legacy_fixture();
    const auto alias = std::ranges::find_if(project.extra_tables, [](const auto& table) {
        return table.path.starts_with("aliases/");
    });
    require(alias != project.extra_tables.end() && alias->path == "aliases/idrange-00000000-100000000.csv",
            "fixture aliases are not one whole-range partition");
    auto files = project.files.materialize();
    files["aliases/idrange-80000000-100000000.csv"] = write_csv(alias->header, {});
    project.files = files;
    rejects([&] { save_project_new(project, temporary.path / "overlap"); }, "overlapping partition intervals");
    require(!fs::exists(temporary.path / "overlap"), "overlapping ranges published partial output");
}


void library_list_uses_all_project_loaders() {
    Temporary temporary;const auto root=temporary.path/"library-settings";auto project=fixture();
    project.diff_configuration=parse_diff_configuration({{"diff.toml","schema_version=2\nlibrary_paths=['shared.lib']\n"}});save_project_new(project,root);
    const auto plain=load_project_snapshot(root);fs::create_directories(root/".local");
    const std::string local="library_paths=['machine.lib']\n";write(root/".local/diff.toml",local);
    const auto check=[&](const DiffConfiguration& c){require(c.library_paths().size()==1 && c.library_paths().front()=="machine.lib" && c.local_text()==local,"A project loader bypassed the common library settings loader");};
    check(load_project(root).diff_configuration);check(load_project_snapshot(root).project().diff_configuration);check(load_project_read_view(root).diff_configuration());check(refresh_project_snapshot(plain).project().diff_configuration);
    require(load_project(root).digest==plain.project().digest && load_project(root).mapping_digest==plain.project().mapping_digest,"Local library list changed mapping identity");
    require(!fs::exists(root/".local/.gitignore"),"Library settings load wrote a file");
}

void local_settings_load_and_save()
{
    Temporary temporary;
    const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto plain = load_project_snapshot(root);
    require(!fs::exists(root / ".local/diff.toml") && !fs::exists(root / ".local/.gitignore"), "Read created local settings files");
    fs::create_directories(root / ".local");
    const std::string local = "\xef\xbb\xbfschema_version=1\r\nrebuilt_root='../machine-objects'\r\n";
    write(root / ".local/diff.toml", local);
    const auto loaded = load_project_snapshot(root);
    require(loaded.project().diff_configuration.rebuilt_root() == "../machine-objects", "This machine settings were not loaded");
    require(load_project(root).diff_configuration.local_text() == local, "Ordinary loader lost local bytes");
    require(load_project_read_view(root).diff_configuration().local_text() == local, "Read-view loader lost local bytes");
    require(loaded.project().digest == plain.project().digest && loaded.project().mapping_digest == plain.project().mapping_digest,
            "This machine settings changed project or mapping identity");
    const auto refreshed = refresh_project_snapshot(plain);
    require(refreshed.project().diff_configuration.local_text() == local, "Refresh missed a local-only edit");
    require(&refresh_project_snapshot(refreshed).project() == &refreshed.project(), "Unchanged local text rebuilt the model");
    auto draft = loaded.project();
    draft.name = "Shared edit";
    auto saved = commit_project_changes(loaded, prepare_project_changes(loaded, draft, "Shared edit"));
    require(saved.snapshot.project().diff_configuration.local_text() == local && read(root / ".local/diff.toml") == local,
        "Shared save dropped local layer");
    require(!fs::exists(root / ".local/.gitignore"), "Shared save created local ignore file");
    std::size_t settings_parses = 0; NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& p) { if (p.phase == "diff-settings") ++settings_parses; };
    const auto changed_shared = refresh_project_snapshot(loaded, nullptr, &control);
    require(changed_shared.project().name == "Shared edit" && settings_parses == 0, "Mapping refresh reparsed unchanged settings");
    const auto rebound = rebind_project_reference(saved.snapshot.project(), "reference-a", "anchor:bss-id");
    save_reference(saved.snapshot, rebound);
    require(load_project(root).diff_configuration.local_text() == local, "Reference edit dropped local layer");
    save_project_new(load_project(root), temporary.path / "export");
    require(!fs::exists(temporary.path / "export/.local"), "Save as copied This machine settings");
    const auto other = temporary.path / "other";
    save_project_new(load_project(root), other);
    fs::create_directories(other / ".local");
    write(other / ".local/diff.toml", "schema_version=1\nrebuilt_root='../other-machine'\n");
    const auto first = load_project(root), second = load_project(other);
    require(first.mapping_digest == second.mapping_digest && first.digest == second.digest,
        "Two machines disagree on project or mapping identity");
    write(root / "diff.toml", "\xef\xbb\xbfschema_version=1\r\nsource_root='../shared-source'\r\n");
    require(load_project(root).diff_configuration.source_root() == "../shared-source", "Shared CRLF/BOM did not load");
    write(other / "diff.toml", read(root / "diff.toml"));
    const auto shared_first = load_project(root), shared_second = load_project(other);
    require(shared_first.digest == shared_second.digest && shared_first.mapping_digest == shared_second.mapping_digest,
        "Shared settings made mapping identity depend on This machine");
    const auto bom_base = load_project_snapshot(root);
    auto bom_draft = bom_base.project(); bom_draft.name = "Keep settings text style";
    commit_project_changes(bom_base, prepare_project_changes(bom_base, bom_draft, "Shared save with BOM"));
    require(read(root / "diff.toml") == shared_first.diff_configuration.files().at("diff.toml"), "Shared save changed BOM or CRLF");
    auto named = fixture(); named.modules.front().file = "modules/diff.toml";
    const auto named_root = temporary.path / "named-module";
    save_project_new(named, named_root);
    auto module_text = read(named_root / "modules/diff.toml");
    const auto newline = module_text.find('\n'); require(newline != module_text.npos, "Missing module line break");
    module_text.insert(newline, "\r"); write(named_root / "modules/diff.toml", module_text);
    rejects([&] { (void)load_project(named_root); }, "unsupported line break");
}
void local_only_save_compare_and_swap_and_recovery()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const auto base = load_project_snapshot(root);
    auto draft = base.project();
    draft.diff_configuration = with_diff_build_paths({}, {"", "../objects", {}, {}, {}}, DiffSettingsFile::ThisMachine);
    const auto changes = prepare_project_changes(base, draft, "Local edit");
    require(changes.files().empty() && !changes.empty() && changes.local_before().empty(), "Local-only edit did not form a save");
    const auto saved = commit_project_changes(base, changes);
    require(saved.snapshot.project().diff_configuration == draft.diff_configuration && saved.snapshot.project().files == base.project().files,
        "Zero-shared-file save lost planned settings");
    require(read(root / ".local/.gitignore") == "*\n", "Local write did not create ignore rule");
    require(saved.snapshot.project().digest == base.project().digest && saved.snapshot.project().mapping_digest == base.project().mapping_digest,
        "Local-only save changed project or mapping identity");
    const auto stamp = fs::last_write_time(root / ".local/diff.toml");
    commit_project_changes(base, changes);
    require(fs::last_write_time(root / ".local/diff.toml") == stamp, "Idempotent retry rewrote local file");
    const auto recovered = recover_project_commit(base, changes);
    require(recovered && recovered->snapshot.project().diff_configuration == draft.diff_configuration, "Recovery lost local_after");
    write(root / ".local/.gitignore", "# keep this\ncache/\n");
    const auto ignore_stamp = fs::last_write_time(root / ".local/.gitignore");
    const auto next = load_project_snapshot(root);
    auto edited = next.project();
    edited.diff_configuration = with_diff_build_paths(edited.diff_configuration, {"", "../next", {}, {}, {}}, DiffSettingsFile::ThisMachine);
    const auto pending = prepare_project_changes(next, edited, "Next local edit");
    const std::string outside = "schema_version=1\nrebuilt_root='../outside'\n";
    write(root / ".local/diff.toml", outside);
    rejects([&] { commit_project_changes(next, pending); }, "This machine's settings changed on disk. Reload them before saving.");
    require(read(root / ".local/diff.toml") == outside, "CAS overwrote outside edit");
    // Shared edits remain saveable while the local file has an outside edit.
    auto shared = next.project(); shared.name = "Shared while local changed";
    commit_project_changes(next, prepare_project_changes(next, shared, "Shared only"));
    require(read(root / ".local/diff.toml") == outside, "Shared save overwrote outside edit");
    write(root / ".local/diff.toml", pending.local_after());
    // Retry compares the local bytes independently from the unchanged shared files.
    const auto current = load_project_snapshot(root);
    auto retry = current.project(); retry.diff_configuration = edited.diff_configuration;
    commit_project_changes(current, prepare_project_changes(current, retry, "Retry"));
    require(read(root / ".local/.gitignore") == "# keep this\ncache/\n" && fs::last_write_time(root / ".local/.gitignore") == ignore_stamp,
        "Existing ignore file was touched");
    auto cleared = current.project(); cleared.diff_configuration = with_local_text(cleared.diff_configuration, "");
    commit_project_changes(current, prepare_project_changes(current, cleared, "Remove local settings"));
    require(!fs::exists(root / ".local/diff.toml"), "Empty local layer did not delete file");
}
void local_write_survives_shared_failure()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto base = load_project_snapshot(root);
    auto draft = base.project(); draft.name = "Shared and local";
    draft.diff_configuration = with_diff_build_paths({}, {"", "../objects", {}, {}, {}}, DiffSettingsFile::ThisMachine);
    const auto changes = prepare_project_changes(base, draft, "Two layers");
    const auto manifest = read(root / "project.toml");
    write(root / "project.toml", manifest + "# outside edit\n");
    rejects([&] { commit_project_changes(base, changes); }, "Project changed on disk; reload before saving.");
    require(!fs::exists(root / ".local/diff.toml"), "A refused Shared save wrote This machine settings");
    write(root / "project.toml", manifest);
    const auto saved = commit_project_changes(base, changes);
    require(saved.snapshot.project().name == draft.name && saved.snapshot.project().diff_configuration == draft.diff_configuration,
        "Retry after Shared failure lost local layer");
    const auto recovered = recover_project_commit(base, changes);
    require(recovered && recovered->snapshot.project().diff_configuration == draft.diff_configuration, "Shared recovery lost local_after");
}
void shared_receipt_keeps_the_current_local_layer()
{
    Temporary temporary; const auto root=temporary.path / "project"; save_project_new(fixture(),root);
    auto base=load_project_snapshot(root); auto draft=base.project(); draft.name="Changed";
    const auto saved=commit_project_changes(base,prepare_project_changes(base,draft,"Shared name"));
    const auto changes=reverse_project_changes(read_project_changes(saved.snapshot,saved.change_id));
    const std::string local="schema_version=1\nrebuilt_root='../latest'\n";
    write(root / ".local/diff.toml",local); base=load_project_snapshot(root);
    require(materialize_project_changes(base,changes).diff_configuration.local_text()==local,
        "Shared receipt materialization restored an old local layer");
    const auto committed=commit_project_changes(base,changes);
    require(committed.snapshot.project().diff_configuration.local_text()==local,
        "Shared receipt commit adopted an old local layer");
}

void local_only_save_checks_shared_freshness_first()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root);
    const std::string before="schema_version=1\nrebuilt_root='../before'\n";
    fs::create_directories(root / ".local");
    write(root / ".local/diff.toml", before);
    const auto base=load_project_snapshot(root); auto draft=base.project();
    draft.diff_configuration=with_local_text(draft.diff_configuration,"schema_version=1\nrebuilt_root='../after'\n");
    const auto changes=prepare_project_changes(base,draft,"Local only");
    require(changes.files().empty(), "Fixture changed Shared");
    write(root / "project.toml", read(root / "project.toml") + "# outside\n");
    rejects([&] { commit_project_changes(base,changes); }, "changed on disk");
    require(read(root / ".local/diff.toml")==before, "A stale local-only save changed disk bytes");
}
#ifdef _WIN32
struct HeldFile {
    HANDLE value;
    explicit HeldFile(const fs::path& path) : value(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) { require(value!=INVALID_HANDLE_VALUE,"Cannot hold fixture file"); }
    ~HeldFile() { CloseHandle(value); }
};
#endif
void local_scratch_is_removed_after_failed_publication()
{
#ifdef _WIN32
    Temporary temporary; const auto root=temporary.path / "project"; save_project_new(fixture(),root);
    const std::string before="schema_version=1\nrebuilt_root='../before'\n";
    fs::create_directories(root / ".local");
    write(root / ".local/diff.toml",before);
    const auto base=load_project_snapshot(root); auto draft=base.project();
    draft.diff_configuration=with_local_text(draft.diff_configuration,"schema_version=1\nrebuilt_root='../after'\n");
    const auto changes=prepare_project_changes(base,draft,"Local only");
    {
        HeldFile held(root / ".local/diff.toml");
        rejects([&] { commit_project_changes(base,changes); }, "atomic publication failed");
        require(read(root / ".local/diff.toml")==before, "Failed local replacement changed disk bytes");
        require(!fs::exists(root / ".local/diffzilla/local-settings.tmp"), "Failed local publication left settings scratch");
    }
    require(commit_project_changes(base,changes).snapshot.project().diff_configuration==draft.diff_configuration,
        "Local publication did not retry cleanly");
#else
    ::diffzilla::test::skip("Windows file sharing rules");
#endif
}
void local_write_retries_after_shared_publication_failure()
{
#ifdef _WIN32
    Temporary temporary; const auto root=temporary.path / "project"; save_project_new(fixture(),root);
    const auto base=load_project_snapshot(root); auto draft=base.project(); draft.name="Changed";
    draft.diff_configuration=with_local_text(draft.diff_configuration,"schema_version=1\nrebuilt_root='../after'\n");
    const auto changes=prepare_project_changes(base,draft,"Two layers");
    {
        HeldFile held(root / "project.toml");
        rejects([&] { commit_project_changes(base,changes); }, "atomic publication failed");
        require(read(root / ".local/diff.toml")==changes.local_after(), "Local was not published before Shared");
    }
    const auto saved=commit_project_changes(base,changes);
    require(saved.snapshot.project().diff_configuration==draft.diff_configuration && saved.snapshot.project().name==draft.name,
        "Retry after Shared publication failure lost a layer");
#else
    ::diffzilla::test::skip("Windows file sharing rules");
#endif
}

void bad_local_settings_are_nonfatal()
{
    Temporary temporary; const auto root = temporary.path / "project";
    save_project_new(fixture(), root); const auto plain = load_project(root);
    for (const auto* text : {"", "[broken", "schema_version=42\n"}) {
        write(root / ".local/diff.toml", text);
        const auto bad = load_project(root);
        require(!bad.diff_configuration.local_problem().empty() && bad.diff_configuration.local_text() == text
            && bad.digest == plain.digest && bad.mapping_digest == plain.mapping_digest, "Bad local settings refused project or changed mapping");
    }
    fs::remove(root / ".local/diff.toml"); fs::create_directory(root / ".local/diff.toml");
    const auto unreadable = load_project_snapshot(root);
    require(!unreadable.project().diff_configuration.local_problem().empty(), "Unreadable local settings refused project or hid problem");
    SnapshotRefreshStats statistics;
    const auto unchanged = refresh_project_snapshot(unreadable, &statistics);
    require(statistics.model_reused && &unchanged.project() == &unreadable.project(),
        "An unchanged unreadable local file rebuilt the mapping on every refresh");
    fs::remove(root / ".local/diff.toml");
    require(refresh_project_snapshot(unreadable).project().diff_configuration.local_problem().empty(), "Unreadable-file problem survived a repaired local layer");
    require(!fs::exists(root / ".local/.gitignore"), "Bad local read created ignore rule");
}

void local_read_problem_survives_replay()
{
    Temporary temporary; const auto root = temporary.path / "project";
    auto project = fixture();
    project.diff_configuration = diffzilla::testing::with_old_build_table({}, "all", {"tool", {}, "."});
    save_project_new(project, root);
    auto base = load_project_snapshot(root); auto draft = base.project(); draft.name = "Changed";
    const auto saved = commit_project_changes(base, prepare_project_changes(base, draft, "Name"));
    fs::create_directory(root / ".local/diff.toml");
    base = load_project_snapshot(root);
    const auto changes = reverse_project_changes(read_project_changes(base, saved.change_id));
    const auto materialized = materialize_project_changes(base, changes);
    require(!materialized.diff_configuration.local_problem().empty() && materialized.diff_configuration.build_commands().empty(),
        "Materializing a reversal dropped a local read problem and restored Shared commands");
    const auto committed = commit_project_changes(base, changes);
    require(!committed.snapshot.project().diff_configuration.local_problem().empty()
        && committed.snapshot.project().diff_configuration.build_commands().empty(),
        "A non-planned commit restored Shared commands after a local read error");
}

} // namespace

namespace {
void claims_and_grades_round_trip()
{
    Temporary temp;
    const auto root = temp.path / "project";
    auto project = fixture();
    save_project_new(project, root);
    const auto legacy = load_project_snapshot(root);
    require(legacy.project().schema_version == 1, "Legacy mapping changed schema");
    const auto put = [&](MetadataKind kind, std::vector<std::string> row) {
        const auto& schema = metadata_schema(kind);
        project.extra_tables.push_back({std::string(schema.default_path), schema.header, {std::move(row)}});
    };
    put(MetadataKind::ClaimGroup, {"replica", "Three copies", "3", "retired-replica"});
    put(MetadataKind::Claim, {"unidentified", "section-id", "0x3010", "0x3020", "", "module:module-id",
        "zero-bss", "Unknown buffer", "replica", "second"});
    put(MetadataKind::Grade, {"extent", "claim", "unidentified", "extent", "attested", "Exact size", "", "",
        "0x3010", "0x3020", "", ""});
    put(MetadataKind::ClaimOrigin, {"origin", "data-symbol", "old-claim", "0x3008", "0x300c", "Old note", "", ""});
    derive_format_state(project);
    const auto annotated_root = temp.path / "annotated";
    save_project_new(project, annotated_root);
    const auto snapshot = load_project_snapshot(annotated_root);
    require(snapshot.project().schema_version == 3 && snapshot.project().required_features.at("claims-and-grades") == 1,
        "Annotation feature missing");
    require(project_claims(snapshot.project()).front().replica_slot == "second" &&
        project_claim_groups(snapshot.project()).front().former_group == "retired-replica" &&
        project_grades(snapshot.project()).front().end == 0x3020 &&
        project_claim_origins(snapshot.project()).front().former_claim == "old-claim", "Annotation rows changed");
    const std::string_view headers[]{
        "id,section,start,end,owner,candidate_owner,content,reason,replica_group,replica_slot",
        "id,label,expected_copies,former_group",
        "id,subject_kind,subject,axis,grade,basis,asserted_owner,asserted_name,start,end,witness_kind,witness_key",
        "id,symbol,former_claim,start,end,reason,replica_group,replica_slot"
    };
    for (std::size_t i = 0; i < std::size(annotation_kinds); ++i)
        require(read(annotated_root / metadata_schema(annotation_kinds[i]).default_path).starts_with(std::string(headers[i]) + "\n"),
            "Annotation header or partition changed");
    const auto manifest = annotated_root / "project.toml";
    auto text = read(manifest);
    const auto marker = text.find("claims_and_grades_version = 1\n");
    require(marker != text.npos && text.starts_with("format = \"diffzilla-project\"\nrevision = 2\n"), "Missing manifest marker");
    auto unsupported = text;
    unsupported[marker + std::string_view("claims_and_grades_version = ").size()] = '2';
    write(manifest, unsupported);
    rejects([&] { (void)load_project_snapshot(annotated_root); }, "newer diffzilla");
    auto missing = text;
    missing.erase(marker, std::string_view("claims_and_grades_version = 1\n").size());
    write(manifest, missing);
    rejects([&] { (void)load_project_snapshot(annotated_root); }, "must agree");
    write(manifest, text);

    ProjectEditor editor(snapshot);
    require(editor.apply("Revise a claim note", [](Project& p) {
        for (auto& table : p.extra_tables) if (metadata_kind(table.path) == MetadataKind::Claim) table.rows.front()[7] = "Revised";
    }), "Claim note edit did nothing");
    const auto change = editor.prepare_save("Revise a claim note");
    const auto saved = commit_project_changes(snapshot, change).snapshot;
    require(saved.project().files.contains(std::string(metadata_schema(MetadataKind::Claim).default_path)), "Claim moved to another partition");
    ProjectEditor cleanup(saved);
    require(cleanup.apply("Remove annotations", [](Project& p) {
        std::erase_if(p.extra_tables, [](const auto& table) { return annotation_table(table.path); });
    }), "Removing annotations did nothing");
    const auto restored = commit_project_changes(saved, cleanup.prepare_save("Remove annotations")).snapshot;
    require(restored.project().schema_version == 1 && read(manifest).find("claims_and_grades_version") == std::string::npos,
        "Last removal retained schema or marker");
    for (const auto kind : annotation_kinds)
        require(!restored.project().files.contains(std::string(metadata_schema(kind).default_path)), "Empty family retained");
}
} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"library_list_uses_all_project_loaders",library_list_uses_all_project_loaders},
        {"local_settings_load_and_save", local_settings_load_and_save},
        {"local_only_save_compare_and_swap_and_recovery", local_only_save_compare_and_swap_and_recovery},
        {"claims_and_grades_round_trip", claims_and_grades_round_trip},
        {"local_write_survives_shared_failure", local_write_survives_shared_failure},
        {"shared_receipt_keeps_the_current_local_layer", shared_receipt_keeps_the_current_local_layer},
        {"local_only_save_checks_shared_freshness_first", local_only_save_checks_shared_freshness_first},
        {"local_scratch_is_removed_after_failed_publication", local_scratch_is_removed_after_failed_publication},
        {"local_write_retries_after_shared_publication_failure", local_write_retries_after_shared_publication_failure},
        {"local_read_problem_survives_replay", local_read_problem_survives_replay},
        {"bad_local_settings_are_nonfatal", bad_local_settings_are_nonfatal},
        {"csv_quoting_and_encodings", csv_quoting_and_encodings},
        {"csv_budgets", csv_budgets},
        {"save_reopen_and_preserve_bytes", save_reopen_and_preserve_bytes},
        {"absent_sources_table_round_trip", absent_sources_table_round_trip},
        {"complete_writer_preserves_removed_auxiliary_families", complete_writer_preserves_removed_auxiliary_families},
        {"reserved_metadata_paths_are_rejected", reserved_metadata_paths_are_rejected},
#ifdef _WIN32
        {"unicode_path_collisions_are_rejected", unicode_path_collisions_are_rejected},
        {"locked_reference_destination_is_atomic", locked_reference_destination_is_atomic},
#endif
        {"rename_and_move_type_bundles", rename_and_move_type_bundles},
        {"atomic_reference_and_stale_snapshot", atomic_reference_and_stale_snapshot},
        {"snapshot_refresh_reuses_only_exact_validated_bytes", snapshot_refresh_reuses_only_exact_validated_bytes},
        {"snapshot_refresh_bounds_read_time_text_validation", snapshot_refresh_bounds_read_time_text_validation},
        {"snapshot_refresh_observation_preserves_locked_enumeration", snapshot_refresh_observation_preserves_locked_enumeration},
        {"snapshot_refresh_cancellation_preserves_recovery_and_inputs", snapshot_refresh_cancellation_preserves_recovery_and_inputs},
        {"snapshot_refresh_preserves_lock_and_recovery", snapshot_refresh_preserves_lock_and_recovery},
        {"snapshot_and_editable_draft_are_separate", snapshot_and_editable_draft_are_separate},
        {"reference_persistence_only_accepts_rebinding", reference_persistence_only_accepts_rebinding},
        {"unresolved_reference_noop_is_preserved", unresolved_reference_noop_is_preserved},
        {"malformed_schema_and_duplicate_ids", malformed_schema_and_duplicate_ids},
        {"revision_one_manifest_derives_schema_and_features", revision_one_manifest_derives_schema_and_features},
        {"relocation_targets_version_follows_saved_records", relocation_targets_version_follows_saved_records},
        {"relocation_targets_version_legacy_and_targeted_saves", relocation_targets_version_legacy_and_targeted_saves},
        {"relocation_targets_version_recovers_interrupted_save", relocation_targets_version_recovers_interrupted_save},
        {"old_and_unknown_manifests_are_refused", old_and_unknown_manifests_are_refused},
        {"old_id_prefix_shards_are_refused_by_name", old_id_prefix_shards_are_refused_by_name},
        {"switch_evidence_derives_its_feature", switch_evidence_derives_its_feature},
        {"schema3_retains_all_fold_families", schema3_retains_all_fold_families},
        {"dense_partition_local_overflow", dense_partition_local_overflow},
        {"removes_empty_address_partition", [] { removes_empty_symbol_partition(true); }},
        {"removes_empty_hashed_partition", [] { removes_empty_symbol_partition(false); }},
        {"preserves_legacy_header_only_partitions", preserves_legacy_header_only_partitions},
        {"a_reference_edit_that_outgrows_its_full_file_still_saves", a_reference_edit_that_outgrows_its_full_file_still_saves},
        {"type_bundle_local_overflow", type_bundle_local_overflow},
        {"unsplittable_records_do_not_publish", unsplittable_records_do_not_publish},
        {"legacy_preservation_and_explicit_repack", legacy_preservation_and_explicit_repack},
        {"module_origin_is_kept_and_defaults_to_object", module_origin_is_kept_and_defaults_to_object},
        {"hash_intervals_scale_with_rows", hash_intervals_scale_with_rows},
        {"overlapping_id_ranges_are_rejected", overlapping_id_ranges_are_rejected},
        {"file_list_names_what_is_missing_and_lists_what_is_new", file_list_names_what_is_missing_and_lists_what_is_new},
    });
}
