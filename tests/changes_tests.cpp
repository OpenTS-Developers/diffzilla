#include "diffzilla/edit.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <type_traits>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using Files = std::map<std::string, std::string>;
using Changes = std::map<std::string, std::pair<std::optional<std::string>, std::optional<std::string>>>;

static_assert(std::is_same_v<decltype(std::declval<ProjectChanges&>().files()), std::span<const ProjectFileChange>>);
static_assert(std::is_same_v<decltype(std::declval<ProjectChanges&>().entities()), std::span<const StableId>>);

using ::diffzilla::test::require;

template<class Function> void rejects(Function function, std::string_view text = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(text) != std::string_view::npos, "Unexpected change-set diagnostic");
        return;
    }
    throw std::runtime_error("Expected change-set rejection");
}

template<class T> T& record(std::vector<T>& records, std::string_view id)
{
    const auto found = std::ranges::find(records, id, &T::id);
    if (found == records.end()) throw std::runtime_error("Missing fixture entity");
    return *found;
}

std::string utf8(std::u8string_view text)
{
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

std::filesystem::path native(std::string_view value)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}

void write(const std::filesystem::path& path, std::string_view bytes)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    require(static_cast<bool>(stream), "Cannot write generated metadata fixture");
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            auto candidate = std::filesystem::temp_directory_path()
                / native(utf8(u8"diffzilla-changes-\u7f16\u8f91-") + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("Cannot create change-set test directory");
    }
    ~TemporaryDirectory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
    std::filesystem::path path;
};

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Synthetic changes";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.sections = {{"section", ".data", Rva{0x1000}, 0x3000}};
    p.modules = {{"module", "main", "main.obj", "modules/main.toml"},
                 {"neighbor", "neighbor", "neighbor.obj", "modules/neighbor.toml"}};
    p.contributions = {{"left", "module", "section", Rva{0x1000}, 0x20, SectionKind::Data, 4},
                       {"right", "module", "section", Rva{0x1020}, 0x20, SectionKind::Data, 4}};
    p.symbols = {{"symbol-left", "_left", {}, "left", Rva{0x1000}},
                 {"symbol-right", "_right", {}, "right", Rva{0x1020}}};
    p.references = {{"reference", "right", Rva{0x1020}, RelocationKind::Dir32, "symbol-left", 0,
                    Rva{0x1000}, ReferenceState::Accepted}};
    p.types = {{"type", "Opaque", 8, 4, "types/shared.toml"}};
    return p;
}

ProjectSnapshot saved(const Project& project, const std::filesystem::path& path)
{
    save_project_new(project, path);
    return load_project_snapshot(path);
}

ProjectSnapshot initial(const std::filesystem::path& path)
{
    const auto generated = saved(fixture(), path);
    write(path / "modules/main.toml", "# Preserve this original formatting comment.\n"
          + generated.project().files.at("modules/main.toml"));
    for (const auto& [name, content] : generated.project().files) {
        if (!name.starts_with("symbols/")) continue;
        auto rows = parse_csv(content);
        std::reverse(rows.begin() + 1, rows.end());
        for (std::size_t i = 1; i < rows.size(); ++i) {
            if (!rows[i][4].empty()) rows[i][4] = std::to_string(std::stoull(rows[i][4], nullptr, 0));
        }
        std::string alternate;
        for (const auto& row : rows) {
            bool first = true;
            for (const auto& field : row) {
                if (!first) alternate += ',';
                first = false;
                alternate += '"';
                for (char c : field) { if (c == '"') alternate += '"'; alternate += c; }
                alternate += '"';
            }
            alternate += '\n';
        }
        write(path / native(name), alternate);
    }
    return load_project_snapshot(path);
}

struct Session {
    TemporaryDirectory directory;
    ProjectSnapshot base;
    Session() : base(initial(directory.path / std::filesystem::path(u8"\u9879\u76ee"))) {}
};

std::optional<std::string> contents(const Files& files, const std::string& path)
{
    const auto found = files.find(path);
    return found == files.end() ? std::nullopt : std::optional<std::string>{found->second};
}

Changes changes_by_path(const ProjectChanges& changes)
{
    Changes result;
    for (const auto& file : changes.files()) {
        require(file.before != file.after, "Change set contains an unchanged file");
        require(result.emplace(file.path, std::pair{file.before, file.after}).second, "Change set repeats a file");
    }
    return result;
}

void check_sparse_result(const ProjectChanges& changes, const Files& before, const Files& after)
{
    auto projected = before;
    for (const auto& [path, bytes] : changes_by_path(changes)) {
        require(bytes.first == contents(before, path), "Sparse before bytes differ from the loaded snapshot");
        require(bytes.second == contents(after, path), "Sparse after bytes differ from the serialized draft");
        if (bytes.second) projected[path] = *bytes.second;
        else projected.erase(path);
    }
    require(projected == after, "Sparse files do not reconstruct the complete edited metadata");
    require(changes.files().size() < before.size() + after.size(), "Change set retained two whole metadata snapshots");
}

void sparse_rename_and_identity_guards()
{
    Session session;
    auto draft = session.base.project();
    record(draft.symbols, "symbol-left").name = "_renamed_left";
    const auto changes = prepare_project_changes(session.base, draft, "Rename left symbol");
    const auto expected = saved(draft, session.directory.path / "expected");
    require(!changes.empty() && changes.before_digest() == session.base.project().digest
        && changes.after_digest() == expected.project().digest, "Prepared content identities are wrong");
    require(changes.description() == "Rename left symbol", "Prepared description was lost");
    const std::set<std::string> entities(changes.entities().begin(), changes.entities().end());
    require(entities == std::set<std::string>{"symbol-left"}, "Rename affected unrelated stable identities");
    for (const auto& file : changes.files()) require(file.path.starts_with("symbols/"), "Symbol rename rewrote unrelated metadata");
    check_sparse_result(changes, session.base.project().files.view(), expected.project().files.view());
    require(load_project_snapshot(session.base.project().root).project().files == session.base.project().files,
            "Preparation mutated on-disk metadata");
    const std::vector<std::function<void(Project&)>> invalid{
        [](Project& p) { p.id = "other"; }, [](Project& p) { p.image.id = "other-image"; },
        [](Project& p) { p.image.name = "other.exe"; }, [](Project& p) { p.image.sha256[0] = 'b'; },
        [](Project& p) { ++p.image.image_base; }, [](Project& p) { ++p.image.image_size; },
        [](Project& p) { p.root /= "other"; }, [](Project& p) { p.files.clear(); },
        [](Project& p) { p.digest += '0'; }, [](Project& p) { p.symbols[0].contribution_id = "missing"; },
    };
    for (const auto& change : invalid) {
        auto altered = session.base.project(); change(altered);
        rejects([&] { (void)prepare_project_changes(session.base, altered, "Invalid change"); });
    }
}

void durable_group_undo_redo()
{
    Session session;
    const auto module_path = utf8(u8"modules/\u7c7b\u578b.toml");
    const auto type_path = utf8(u8"types/\u578b.toml");
    auto draft = session.base.project();
    record(draft.contributions, "left").size = 0x10;
    auto& right = record(draft.contributions, "right");
    right.rva = Rva{0x1010}; right.size = 0x30; right.module_id = "neighbor";
    record(draft.symbols, "symbol-right").rva = Rva{0x1010};
    draft.references[0].contribution_id = "left"; draft.references[0].source = Rva{0x100c};
    auto& module = record(draft.modules, "module");
    module.name = "Renamed main"; module.file = module_path; module.object_path = "objects/renamed.obj";
    draft.types[0].name = "Renamed opaque"; draft.types[0].bundle = type_path;
    const auto expected = saved(draft, session.directory.path / "expected");
    const auto changes = prepare_project_changes(session.base, draft, "Move boundary and ownership");
    const std::set<std::string> entities(changes.entities().begin(), changes.entities().end());
    for (const auto* id : {"left", "right", "symbol-right", "reference", "module", "type"})
        require(entities.contains(id), "Grouped changes omitted an affected stable identity");
    check_sparse_result(changes, session.base.project().files.view(), expected.project().files.view());
    const auto files = changes_by_path(changes);
    require(files.at("modules/main.toml").first && !files.at("modules/main.toml").second, "Old module file is not deleted");
    require(!files.at(module_path).first && files.at(module_path).second, "New Unicode module file is not created");
    require(!files.at(type_path).first && files.at(type_path).second, "New type bundle is not created");
    const auto committed = commit_project_changes(session.base, changes);
    require(!committed.change_id.empty(), "Changed commit has no durable change ID");
    require(committed.snapshot.project().files == expected.project().files
        && committed.snapshot.project().digest == expected.project().digest, "Committed group differs from its prepared snapshot");
    require(load_project_snapshot(session.base.project().root).project().files == expected.project().files,
            "Complete group was not published to disk");
    const auto receipt = read_project_changes(committed.snapshot, committed.change_id);
    require(receipt.before_digest() == changes.before_digest() && receipt.after_digest() == changes.after_digest(),
            "Durable receipt lost transaction identities");
    require(changes_by_path(receipt) == files, "Durable receipt lost exact before/after bytes");
    const auto reverse = reverse_project_changes(receipt);
    require(reverse.before_digest() == receipt.after_digest() && reverse.after_digest() == receipt.before_digest(),
            "Reverse change has incorrect direction");
    const auto undone = commit_project_changes(committed.snapshot, reverse);
    require(undone.snapshot.project().files == session.base.project().files
        && undone.snapshot.project().digest == session.base.project().digest, "Durable undo did not restore exact original bytes");
    require(!std::filesystem::exists(session.base.project().root / native(type_path)), "Undo retained a newly created type bundle");
    require(std::filesystem::exists(session.base.project().root / "modules/main.toml"), "Undo did not restore deleted module file");
    const auto undo_receipt = read_project_changes(undone.snapshot, undone.change_id);
    const auto redone = commit_project_changes(undone.snapshot, reverse_project_changes(undo_receipt));
    require(redone.snapshot.project().files == expected.project().files
        && redone.snapshot.project().digest == expected.project().digest, "Durable redo did not restore exact edited bytes");
    require(recover_project(session.base.project().root) == "No recovery needed", "Completed transactions left pending recovery");
}

void stale_and_noop()
{
    Session session;
    const auto none = prepare_project_changes(session.base, session.base.project(), "No change");
    require(none.empty() && none.entities().empty() && none.before_digest() == none.after_digest(), "No-op retained changes");
    const auto noop = commit_project_changes(session.base, none);
    require(noop.change_id.empty() && noop.snapshot.project().files == session.base.project().files
        && noop.snapshot.project().digest == session.base.project().digest, "No-op published a durable transaction");
    auto draft = session.base.project(); draft.name = "First edit";
    const auto changes = prepare_project_changes(session.base, draft, "Rename project");
    const auto committed = commit_project_changes(session.base, changes);
    rejects([&] { (void)commit_project_changes(session.base, changes); }, "Project changed on disk; reload before saving.");
    auto competing = session.base.project(); competing.name = "Competing edit";
    const auto stale = prepare_project_changes(session.base, competing, "Competing rename");
    rejects([&] { (void)commit_project_changes(committed.snapshot, stale); }, "stale");
    require(load_project_snapshot(session.base.project().root).project().files == committed.snapshot.project().files,
            "Rejected stale commit changed live metadata");
    require(recover_project(session.base.project().root) == "No recovery needed", "Stale failure left a recovery journal");
}

void reconcile_exact_before_and_after()
{
    Session session;
    const auto none = prepare_project_changes(session.base, session.base.project(), "No change");
    require(!recover_project_commit(session.base, none), "No-op reconciliation invented a receipt");
    auto draft = session.base.project(); draft.name = "Saved without acknowledgement";
    const auto changes = prepare_project_changes(session.base, draft, "Prepared rename");
    require(!recover_project_commit(session.base, changes), "Uncommitted changes were reported saved");
    require(load_project_snapshot(session.base.project().root).project().files == session.base.project().files,
            "Before-state reconciliation changed canonical metadata");
    const auto committed = commit_project_changes(session.base, changes);
    const auto recovered = recover_project_commit(session.base, changes);
    require(recovered && recovered->change_id == committed.change_id, "Reconciliation lost the verified saved receipt ID");
    require(recovered->snapshot.project().files == committed.snapshot.project().files
        && recovered->snapshot.project().digest == changes.after_digest(), "Reconciliation returned a different saved snapshot");
    const auto repeated = recover_project_commit(session.base, changes);
    require(repeated && repeated->change_id == committed.change_id, "Repeated reconciliation created a new receipt");
    require(load_project_snapshot(session.base.project().root).project().files == committed.snapshot.project().files,
            "After-state reconciliation changed canonical metadata");
    rejects([&] { (void)recover_project_commit(committed.snapshot, changes); }, "stale");
}

void reconciliation_rejects_external_state_and_damaged_receipts()
{
    Session session;
    auto draft = session.base.project(); draft.name = "Expected rename";
    const auto changes = prepare_project_changes(session.base, draft, "Expected rename");
    auto outside = session.base.project(); outside.name = "Different rename";
    const auto external_changes = prepare_project_changes(session.base, outside, "External rename");
    const auto external = commit_project_changes(session.base, external_changes);
    rejects([&] { (void)recover_project_commit(session.base, changes); }, "external changes");
    require(load_project_snapshot(session.base.project().root).project().files == external.snapshot.project().files,
            "Conflicting reconciliation overwrote external metadata");
    (void)commit_project_changes(external.snapshot, reverse_project_changes(external_changes));
    const auto committed = commit_project_changes(session.base, changes);
    const auto state = session.base.project().root / ".local/diffzilla";
    const auto receipt = state / "history" / committed.change_id;
    const auto hidden = state / "test-hidden-receipt";
    std::filesystem::rename(receipt, hidden);
    rejects([&] { (void)recover_project_commit(session.base, changes); }, "history receipt does not exist");
    std::filesystem::rename(hidden, receipt);
    const auto blob = receipt / "after/0.bin";
    std::ifstream stream(blob, std::ios::binary);
    require(static_cast<bool>(stream), "Cannot read synthetic saved receipt blob");
    const std::string bytes{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    stream.close();
    write(blob, bytes + "corrupted");
    rejects([&] { (void)recover_project_commit(session.base, changes); }, "backup or staged bytes differ");
    write(blob, bytes);
    const auto restored = recover_project_commit(session.base, changes);
    require(restored && restored->change_id == committed.change_id,
            "Reconciliation did not recover after exact receipt restoration");
    require(load_project_snapshot(session.base.project().root).project().files == committed.snapshot.project().files,
            "Receipt validation changed canonical metadata");
}

void reconciliation_recovers_prepared_receipt()
{
    Session session;
    auto draft = session.base.project(); draft.name = "Prepared interrupted rename";
    const auto changes = prepare_project_changes(session.base, draft, "Interrupted rename");
    const auto committed = commit_project_changes(session.base, changes);
    const auto state = session.base.project().root / ".local/diffzilla";
    require(!std::filesystem::exists(state / "pending"), "Fixture already has a pending transaction");
    std::filesystem::rename(state / "history" / committed.change_id, state / "pending");
    for (const auto& file : changes.files()) {
        require(file.before && file.after, "Prepared-recovery fixture unexpectedly adds or removes a file");
        write(session.base.project().root / native(file.path), *file.before);
    }
    const auto recovered = recover_project_commit(session.base, changes);
    require(recovered && recovered->change_id == committed.change_id, "Pending recovery did not return its published receipt");
    require(recovered->snapshot.project().files == committed.snapshot.project().files,
            "Pending recovery returned an incomplete after snapshot");
    require(!std::filesystem::exists(state / "pending") && std::filesystem::exists(state / "history" / committed.change_id),
            "Reconciliation did not finish normal journal publication");
}

std::vector<std::string> physical_lines(std::string_view bytes)
{
    std::vector<std::string> result;
    for (std::size_t start = 0; start < bytes.size();) {
        const auto newline = bytes.find('\n', start);
        const auto end = newline == bytes.npos ? bytes.size() : newline + 1;
        result.emplace_back(bytes.substr(start, end - start)); start = end;
    }
    return result;
}

std::string quoted_csv(const std::vector<std::vector<std::string>>& rows)
{
    std::string result;
    for (const auto& row : rows) {
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (i) result += ',';
            result += '"';
            for (const auto c : row[i]) { result += c; if (c == '"') result += '"'; }
            result += '"';
        }
        result += '\n';
    }
    return result;
}

void require_one_physical_row(const ProjectChanges& changes, std::string_view family)
{
    require(changes.files().size() == 1, "Single-record edit changed several CSV files");
    const auto& file = changes.files().front();
    require(file.path.starts_with(family) && file.before && file.after, "Wrong CSV family or file presence changed");
    const auto before = physical_lines(*file.before), after = physical_lines(*file.after);
    require(before.size() == after.size() && before.front() == after.front(), "CSV edit changed its header or physical row count");
    std::size_t changed = 0;
    for (std::size_t i = 0; i < before.size(); ++i) if (before[i] != after[i]) ++changed;
    require(changed == 1, "Single-record edit changed more than one physical CSV row");
}

void rebind_preserves_original_rows_and_undo_bytes()
{
    for (const bool quoted : {false, true}) {
        TemporaryDirectory directory;
        auto p = fixture();
        const auto original = p.references.front();
        p.references.clear();
        for (const auto& [id, source] : std::vector<std::pair<std::string, std::uint32_t>>{
                {"ref-z", 0x1020}, {"ref-a", 0x1024}, {"ref-m", 0x1028}}) {
            auto reference = original; reference.id = id; reference.source = Rva{source};
            p.references.push_back(std::move(reference));
        }
        const auto generated = saved(p, directory.path / "base");
        const auto file = generated.project().references.front().file;
        auto rows = parse_csv(generated.project().files.at(file));
        std::sort(rows.begin() + 1, rows.end(), [](const auto& a, const auto& b) {
            return std::stoul(a[2], nullptr, 0) < std::stoul(b[2], nullptr, 0);
        });
        if (quoted) {
            for (auto row = rows.begin() + 1; row != rows.end(); ++row) {
                (*row)[2] = std::to_string(std::stoul((*row)[2], nullptr, 0));
                (*row)[5] = "0"; (*row)[6] = "4096";
            }
        }
        auto bytes = quoted ? quoted_csv(rows) : write_csv(rows.front(), {rows.begin() + 1, rows.end()});
        if (quoted) bytes.pop_back();
        write(generated.project().root / native(file), bytes);
        const auto base = load_project_snapshot(generated.project().root);
        ProjectEditor editor(base);
        editor.apply("Rebind middle physical row", [](Project& draft) {
            record(draft.references, "ref-a") = rebind_project_reference(draft, "ref-a", "symbol-right");
        });
        const auto changes = editor.prepare_save("Save only the selected binding");
        require_one_physical_row(changes, "relocs/");
        const auto& after = *changes.files().front().after;
        auto expected = bytes;
        const auto old_binding = quoted ? "\"symbol-left\",\"0\"" : "symbol-left,0x0";
        const auto new_binding = quoted ? "\"symbol-right\",\"-32\"" : "symbol-right,-0x20";
        const auto line = expected.find(quoted ? "\"ref-a\"" : "ref-a,");
        const auto field = expected.find(old_binding, line);
        require(field != expected.npos, "Expected original binding field not found");
        expected.replace(field, std::string_view(old_binding).size(), new_binding);
        require(after == expected, "Rebinding normalized unchanged field spellings or moved a row");
        const auto committed = commit_project_changes(editor.base(), changes);
        editor.mark_saved(committed.snapshot);
        require(editor.undo(), "Saved rebind lost undo history");
        const auto reversal = editor.prepare_save("Save the undone binding");
        require_one_physical_row(reversal, "relocs/");
        const auto undone = commit_project_changes(editor.base(), reversal);
        editor.mark_saved(undone.snapshot);
        require(undone.snapshot.project().files == base.project().files, "Undo and Save did not restore exact original metadata bytes");
        require(undone.snapshot.project().digest == base.project().digest, "Undo and Save changed original mapping digest");
        save_project_new(editor.draft(), directory.path / "repacked", true);
        const auto repacked = load_project_snapshot(directory.path / "repacked");
        const auto ordered = parse_csv(repacked.project().files.at(file));
        require(ordered[1][0] == "ref-a" && ordered[2][0] == "ref-m" && ordered[3][0] == "ref-z",
                "Explicit repack did not retain canonical ID sorting");
    }
}

void every_csv_family_preserves_untouched_rows()
{
    TemporaryDirectory directory;
    auto p = fixture();
    p.sections.push_back({"section-tail", ".tail", Rva{0x3000}, 0x4000});
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"},
            {{"source-a", "first, \"quoted\" source", std::string(64, 'b'), "2"},
             {"source-z", "last source", std::string(64, 'c'), "2"}}},
        {"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
            {{"alias-a", "symbol-left", "first alias", "source-a", "1"},
             {"alias-z", "symbol-right", "last alias", "source-z", "2"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"evidence-a", "note", "symbol-left", "source-a", "1", "first note"},
             {"evidence-z", "note", "symbol-right", "source-z", "2", "last note"}}},
        {"ranges/idrange-00000000-100000000.csv", {"id", "module", "section", "start", "end", "locked", "source", "record"},
            {{"range-a", "module", "section", "0x1000", "0x1010", "false", "source-a", "1"},
             {"range-z", "module", "section", "0x1020", "0x1030", "false", "source-z", "2"}}}
    };
    p.diagnostics = {{Severity::Warning, "first", "left", "module", "First note"},
                     {Severity::Warning, "last", "right", "module", "Last note"}};
    const auto generated = saved(p, directory.path / "base");
    for (const auto& [path, bytes] : generated.project().files) {
        if (!path.ends_with(".csv")) continue;
        auto rows = parse_csv(bytes);
        std::reverse(rows.begin() + 1, rows.end());
        write(generated.project().root / native(path), quoted_csv(rows));
    }
    const auto base = load_project_snapshot(generated.project().root);
    const auto table = [](Project& draft, std::string_view prefix) -> CsvDocument& {
        const auto found = std::ranges::find_if(draft.extra_tables, [&](const auto& value) { return value.path.starts_with(prefix); });
        if (found == draft.extra_tables.end()) throw std::runtime_error("Missing auxiliary fixture table");
        return *found;
    };
    const std::pair<std::string_view, std::function<void(Project&)>> edits[]{
        {"sections.csv", [](Project& draft) { draft.sections.front().name = "Edited, \"section\""; }},
        {"contribs/", [](Project& draft) { draft.contributions.front().alignment = 8; }},
        {"symbols/", [](Project& draft) { draft.symbols.front().display_name = "Edited, \"display\""; }},
        {"sources.csv", [&](Project& draft) { table(draft, "sources").rows.front()[1] = "Edited source"; }},
        {"aliases/", [&](Project& draft) { table(draft, "aliases/").rows.front()[2] = "Edited alias"; }},
        {"evidence/", [&](Project& draft) { table(draft, "evidence/").rows.front()[5] = "Edited evidence"; }},
        {"ranges/", [&](Project& draft) { table(draft, "ranges/").rows.front()[5] = "true"; }},
        {"diagnostics/", [](Project& draft) { draft.diagnostics.back().message = "Edited diagnostic"; }},
    };
    for (const auto& [family, edit] : edits) {
        auto draft = base.project(); edit(draft);
        const auto changes = prepare_project_changes(base, draft, "Edit one CSV record");
        require_one_physical_row(changes, family);
        require(changes.files().front().after->starts_with('"'), "Edited CSV normalized a quoted header");
    }
}

void csv_membership_changes_keep_existing_order()
{
    TemporaryDirectory directory;
    auto p = fixture();
    p.image.image_size = 0x40000; p.sections.front().end = 0x40000;
    p.contributions.push_back({"upper", "module", "section", Rva{0x30000}, 0x40, SectionKind::Data, 4});
    const auto original = p.references.front();
    p.references.clear();
    for (const auto& [id, source] : std::vector<std::pair<std::string, std::uint32_t>>{
            {"ref-z", 0x1020}, {"ref-a", 0x1024}, {"ref-m", 0x1028}, {"ref-upper", 0x30000}}) {
        auto reference = original; reference.id = id; reference.source = Rva{source};
        if (source >= 0x30000) reference.contribution_id = "upper";
        p.references.push_back(std::move(reference));
    }
    const auto generated = saved(p, directory.path / "base");
    const auto original_path = generated.project().references.front().file;
    auto rows = parse_csv(generated.project().files.at(original_path));
    std::sort(rows.begin() + 1, rows.end(), [](const auto& a, const auto& b) {
        return std::stoul(a[2], nullptr, 0) < std::stoul(b[2], nullptr, 0);
    });
    std::vector<std::vector<std::string>> lower{rows.front()}, upper{rows.front()};
    for (auto it = rows.begin() + 1; it != rows.end(); ++it)
        (std::stoul((*it)[2], nullptr, 0) < 0x20000 ? lower : upper).push_back(*it);
    std::filesystem::remove(generated.project().root / native(original_path));
    {
        // The split partition leaves project.toml's list; the two new files are read unlisted.
        const auto manifest_path = generated.project().root / "project.toml";
        std::ifstream input(manifest_path, std::ios::binary);
        std::string manifest((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        input.close();
        const auto line = "    \"" + std::string(original_path) + "\",\n";
        const auto at = manifest.find(line);
        require(at != std::string::npos, "project.toml does not list the split partition");
        manifest.erase(at, line.size());
        write(manifest_path, manifest);
    }
    write(generated.project().root / "relocs/0-20000.csv", quoted_csv(lower));
    write(generated.project().root / "relocs/20000-40000.csv", quoted_csv(upper));
    const auto base = load_project_snapshot(generated.project().root);
    auto draft = base.project();
    std::erase_if(draft.references, [](const auto& ref) { return ref.id == "ref-a"; });
    auto& moved = record(draft.references, "ref-z"); moved.source = Rva{0x30008}; moved.contribution_id = "upper";
    for (const auto* id : {"new-z", "new-a"}) {
        auto added = original; added.id = id; added.source = Rva{id == std::string_view("new-a") ? 0x1030u : 0x1034u};
        draft.references.push_back(std::move(added));
    }
    const auto changes = prepare_project_changes(base, draft, "Move, remove, and add references");
    const auto files = changes_by_path(changes);
    const auto low = parse_csv(*files.at("relocs/0-20000.csv").second);
    const auto high = parse_csv(*files.at("relocs/20000-40000.csv").second);
    require(low.size() == 4 && low[1][0] == "ref-m" && low[2][0] == "new-a" && low[3][0] == "new-z",
            "Added records reordered surviving rows or ignored deterministic append order");
    require(high.size() == 3 && high[1][0] == "ref-upper" && high[2][0] == "ref-z",
            "Moved record reordered rows already in the destination partition");
    require(physical_lines(*files.at("relocs/0-20000.csv").second)[1] == physical_lines(quoted_csv(lower))[3],
            "Membership change normalized an untouched surviving row");
    const auto repeated = prepare_project_changes(base, draft, "Repeat the same changes");
    require(changes_by_path(repeated) == files, "Membership placement is not deterministic");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"sparse_rename_and_identity_guards", sparse_rename_and_identity_guards},
        {"durable_group_undo_redo", durable_group_undo_redo},
        {"stale_and_noop", stale_and_noop},
        {"reconcile_exact_before_and_after", reconcile_exact_before_and_after},
        {"reconciliation_rejects_external_state_and_damaged_receipts", reconciliation_rejects_external_state_and_damaged_receipts},
        {"reconciliation_recovers_prepared_receipt", reconciliation_recovers_prepared_receipt},
        {"rebind_preserves_original_rows_and_undo_bytes", rebind_preserves_original_rows_and_undo_bytes},
        {"every_csv_family_preserves_untouched_rows", every_csv_family_preserves_untouched_rows},
        {"csv_membership_changes_keep_existing_order", csv_membership_changes_keep_existing_order},
    });
}
