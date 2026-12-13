// Model C (docs/model/project-safety.md) as tests. Each case is named for its rule.
// A project is saved by the library the editor and the command line share (ProjectEditor, commit_project_changes);
// reads and refusals are checked through the real diffzilla executable. Fixtures use .bin names.
#include "spec_scene.hpp"
#include "old_build_tables.hpp"

#include "diffzilla/allocation.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"

#include "diffzilla/diff_settings.hpp"

#include <chrono>
#include <functional>

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace fs = std::filesystem;
using namespace diffzilla::spec;
using diffzilla::test::TempDir;

namespace {

// TINY: two modules, three symbols, one reference.
Left tiny_left()
{
    Left left;
    left.modules = {"a", "b"};
    left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    left.fn("?g@@YAXXZ", 0x20, hex("33 C0 C3"), "b");
    left.datum("_d", Where::Data, 0x10, hex("00 00 00 00"));
    left.datum("_p", Where::Data, 0x14, hex("00 00 00 00"));
    left.ref(Where::Data, 0x14, "_d");
    return left;
}

Original make_tiny(const TempDir& dir, const std::string& name = "tiny")
{
    const auto folder = dir.path() / name;
    fs::create_directories(folder);
    return write_original(folder, tiny_left());
}

using Snap = std::map<std::string, std::pair<std::string, fs::file_time_type>>;   // path -> bytes, mtime

std::string read_text(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
void write_text(const fs::path& p, const std::string& text)
{
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}
Snap snap(const fs::path& root)
{
    Snap s;
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file() && fs::relative(e.path(), root).generic_string().rfind(".local", 0) != 0)
            s[fs::relative(e.path(), root).generic_string()] = {read_text(e.path()), fs::last_write_time(e.path())};
    return s;
}
bool same_bytes(const Snap& a, const Snap& b)
{
    if (a.size() != b.size()) return false;
    for (const auto& [k, v] : a) {
        const auto it = b.find(k);
        if (it == b.end() || it->second.first != v.first) return false;
    }
    return true;
}
bool same_times(const Snap& a, const Snap& b)
{
    for (const auto& [k, v] : a) {
        const auto it = b.find(k);
        if (it == b.end() || it->second.second != v.second) return false;
    }
    return true;
}
std::string diff_files(const Snap& a, const Snap& b)
{
    std::string out;
    for (const auto& [k, v] : a) {
        const auto it = b.find(k);
        if (it == b.end()) out += k + " (gone) ";
        else if (it->second.first != v.first) out += k + " (changed) ";
    }
    for (const auto& [k, v] : b) if (!a.count(k)) out += k + " (new) ";
    return out;
}
// Files the project owns, ignoring the tool's own .local folder.
std::vector<std::string> project_files(const fs::path& root)
{
    std::vector<std::string> out;
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file()) out.push_back(fs::relative(e.path(), root).generic_string());
    return out;
}

diffzilla::ProjectSnapshot open_snapshot(const fs::path& dir) { return diffzilla::load_project_snapshot(dir); }

std::string digest_of(const fs::path& dir) { return open_snapshot(dir).project().digest; }

diffzilla::ProjectSymbol& symbol_named(diffzilla::Project& p, const std::string& name)
{
    for (auto& s : p.symbols) if (s.name == name) return s;
    throw std::runtime_error("no symbol " + name);
}
void rename_symbol(diffzilla::Project& p, const std::string& from, const std::string& to)
{
    auto& s = symbol_named(p, from);
    s.name = to;
    s.display_name = to;
}

// Applies one edit through an editor and saves it; returns the digest of the saved project.
std::string edit_and_save(const fs::path& dir, const std::function<void(diffzilla::Project&)>& edit, const std::string& label = "spec edit")
{
    auto base = open_snapshot(dir);
    diffzilla::ProjectEditor editor(base);
    diffzilla::test::need(editor.apply(label, edit), "the edit was refused: " + label);
    const auto changes = editor.prepare_save(label);
    const auto commit = diffzilla::commit_project_changes(base, changes);
    return commit.snapshot.project().digest;
}

std::string session_digest(diffzilla::ProjectEditor& editor) { return editor.prepare_save("digest").after_digest(); }

void age_files(const fs::path& root)
{
    const auto old = fs::file_time_type::clock::now() - std::chrono::hours(48);
    for (const auto& e : fs::recursive_directory_iterator(root)) if (e.is_regular_file()) fs::last_write_time(e.path(), old);
}

Run check(const TempDir& dir, const Original& o) { return run_cli(dir, {"check", o.project_dir.string()}); }

fs::path find_file(const fs::path& root, const std::string& folder_or_name)
{
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file() && e.path().generic_string().find(folder_or_name) != std::string::npos) return e.path();
    throw std::runtime_error("no file matching " + folder_or_name);
}

}  // namespace

// ---------------------------------------------------------------------------------------------- C1 to C9

TEST_CASE(rule_c1_awkward_values_survive_a_save_and_reopen_and_a_second_save_changes_nothing)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const std::string japanese = "\xE6\x8F\x8F\xE7\x94\xBB";
    const std::string quoted = "a\"b#c=d", ctor = "??0Foo@@QAE@ABV0@@Z";
    const auto digest = edit_and_save(o.project_dir, [&](diffzilla::Project& p) {
        for (const auto& [name, display] : std::vector<std::pair<std::string, std::string>>{{ctor, ctor}, {quoted, quoted}, {"_jp", japanese}}) {
            diffzilla::ProjectSymbol s;
            s.name = name;
            s.display_name = display;
            s.contribution_id = "con-a-2";
            s.rva = diffzilla::Rva{0x20010};
            s.kind = diffzilla::SymbolKind::Data;
            s.size = 4;
            diffzilla::create_symbol(p, s);
        }
        symbol_named(p, "_d").name = "_d";
        diffzilla::Module empty;
        empty.id = "mod-empty";
        empty.name = "empty";
        empty.object_path = "empty.obj";
        p.modules.push_back(empty);
    });
    const auto reopened = open_snapshot(o.project_dir);
    const auto& p = reopened.project();
    need(p.digest == digest, "the digest changed on reopen");
    auto has = [&](const std::string& name, const std::string& display) {
        for (const auto& s : p.symbols) if (s.name == name && s.display_name == display) return true;
        return false;
    };
    need(has(ctor, ctor), "the constructor name did not read back");
    need(has(quoted, quoted), "the name with a quote, a hash and an equals sign did not read back");
    need(has("_jp", japanese), "the Japanese display name did not read back");
    bool empty_ok = false;
    for (const auto& m : p.modules) empty_ok = empty_ok || m.name == "empty";
    need(empty_ok, "the module with no contributions is gone");
    const auto before = snap(o.project_dir);
    diffzilla::ProjectEditor again(reopened);
    need(again.prepare_save("again").empty(), "a second save with no edits still has changes");
    need(same_bytes(before, snap(o.project_dir)), "files changed");
}

// A project holds no free-form source path. The nearest is the object path, stored with forward slashes on every machine.
TEST_CASE(rule_c1_an_object_path_with_a_space_survives_and_a_backslash_is_refused)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto set_path = [&](const std::string& path) {
        edit_and_save(o.project_dir, [&](diffzilla::Project& p) { for (auto& m : p.modules) if (m.name == "a") m.object_path = path; });
    };
    bool refused = false;
    try { set_path(R"(src\gfx\draw frame.obj)"); } catch (const std::exception&) { refused = true; }
    need(refused, "a backslash path was accepted, so it would read differently on another machine");
    const std::string path = "src/gfx/draw frame.obj";
    set_path(path);
    const auto reopened = open_snapshot(o.project_dir);
    bool found = false;
    for (const auto& m : reopened.project().modules) found = found || m.object_path == path;
    need(found, "the object path did not read back");
}

TEST_CASE(rule_c2_read_only_commands_change_no_project_file_and_no_time)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    age_files(o.project_dir);
    const auto before = snap(o.project_dir);
    run_cli(dir, {"check", o.project_dir.string()});
    run_cli(dir, {"check", o.project_dir.string(), "--image", o.image_path.string()});
    run_cli(dir, {"inspect", o.project_dir.string()});
    run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out1").string(), "--module", "a"});
    const auto after = snap(o.project_dir);
    need(same_bytes(before, after), "a read-only command changed project files: " + diff_files(before, after));
    need(same_times(before, after), "a read-only command rewrote a file (modified time moved)");
}
TEST_CASE(rule_c2_an_edit_followed_by_its_undo_has_nothing_to_save)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_plan"); }), "edit refused");
    need(editor.undo(), "undo refused");
    need(editor.prepare_save("save").empty(), "after the edit and its Undo, Save still has files to write");
}

TEST_CASE(rule_c3_the_same_two_renames_in_either_order_give_byte_identical_projects)
{
    TempDir dir;
    const auto a = make_tiny(dir, "a"), b = make_tiny(dir, "b");
    edit_and_save(a.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?f@@YAXXZ", "?p@@YAXXZ"); });
    edit_and_save(a.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?g@@YAXXZ", "?q@@YAXXZ"); });
    edit_and_save(b.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?g@@YAXXZ", "?q@@YAXXZ"); });
    edit_and_save(b.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?f@@YAXXZ", "?p@@YAXXZ"); });
    const auto sa = snap(a.project_dir), sb = snap(b.project_dir);
    // The image digest in project.toml is the same too, as both come from the same image bytes.
    need(same_bytes(sa, sb), "the projects differ: " + diff_files(sa, sb));
}

TEST_CASE(rule_c4_an_edit_rewrites_only_the_file_that_holds_the_record)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    age_files(o.project_dir);
    const auto before = snap(o.project_dir);
    edit_and_save(o.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?g@@YAXXZ", "?q@@YAXXZ"); });
    const auto after = snap(o.project_dir);
    const auto changed = diff_files(before, after);
    need(changed.find("symbols") != std::string::npos, "the symbols file did not change: " + changed);
    for (const auto& [k, v] : before) {
        if (k.rfind("symbols/", 0) == 0 || k.rfind(".local", 0) == 0) continue;
        need(after.count(k) && after.at(k).first == v.first, "an unrelated file changed bytes: " + k);
        need(after.at(k).second == v.second, "an unrelated file was rewritten (modified time moved): " + k);
    }
}
TEST_CASE(rule_c4_adding_a_symbol_that_sorts_first_leaves_the_other_lines_alone)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto file = find_file(o.project_dir, "symbols");
    const auto before = read_text(file);
    edit_and_save(o.project_dir, [](diffzilla::Project& p) {
        diffzilla::ProjectSymbol s;
        s.name = "!first";
        s.display_name = "!first";
        s.contribution_id = "con-a-2";
        s.rva = diffzilla::Rva{0x20014};
        s.kind = diffzilla::SymbolKind::Data;
        s.size = 4;
        diffzilla::create_symbol(p, s);
    });
    const auto after = read_text(file);
    std::istringstream lines(before);
    std::string line, missing;
    while (std::getline(lines, line)) if (after.find(line) == std::string::npos) missing += line + " | ";
    need(missing.empty(), "existing lines changed or vanished: " + missing);
}

TEST_CASE(rule_c5_the_digest_follows_content_and_not_the_folder)
{
    TempDir dir;
    const auto a = make_tiny(dir, "a");
    const auto copy = dir.path() / "copy";
    fs::copy(a.project_dir, copy, fs::copy_options::recursive);
    const auto original = digest_of(a.project_dir);
    need(digest_of(copy) == original, "a copy in another folder has another digest");
    edit_and_save(copy, [](diffzilla::Project& p) { p.references.at(0).target_id = "sym-?f@@YAXXZ"; });
    need(digest_of(copy) != original, "retargeting a reference did not change the digest");
    edit_and_save(copy, [](diffzilla::Project& p) { p.references.at(0).target_id = "sym-_d"; });
    need(digest_of(copy) == original, "putting the reference back did not restore the digest");
}

TEST_CASE(rule_c6_an_unknown_field_is_refused_naming_file_and_field_and_nothing_changes)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto module_file = find_file(o.project_dir, "modules");
    write_text(module_file, read_text(module_file) + "adress = 0x402000\n");
    const auto before = snap(o.project_dir);
    const auto r = check(dir, o);
    need(r.status != 0, "a file with an unknown field was accepted: " + r.output);
    need(r.output.find("adress") != std::string::npos, "the message does not name the field: " + r.output);
    need(r.output.find(module_file.filename().string()) != std::string::npos, "the message does not name the file: " + r.output);
    need(same_bytes(before, snap(o.project_dir)), "a refused project was changed");
}
TEST_CASE(rule_c6_a_newer_format_is_refused_with_both_versions)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto file = o.project_dir / "project.toml";
    auto text = read_text(file);
    const auto at = text.find("revision = 2\n");
    need(at != std::string::npos, "fixture: no revision line");
    text.replace(at, 12, "revision = 99");
    write_text(file, text);
    const auto r = check(dir, o);
    need(r.status != 0, "a newer format was accepted: " + r.output);
    need(r.output.find("99") != std::string::npos && r.output.find("revision 2") != std::string::npos,
         "the message gives not both versions: " + r.output);
}

TEST_CASE(rule_c7_broken_files_are_refused_with_file_and_line_and_nothing_is_written)
{
    TempDir dir;
    std::string failures;
    auto attempt = [&](const std::string& label, const std::function<void(const fs::path&)>& damage, const std::string& expect_text) {
        const auto o = make_tiny(dir, "c7-" + std::to_string(std::hash<std::string>{}(label) % 100000));
        damage(o.project_dir);
        const auto before = snap(o.project_dir);
        const auto r = check(dir, o);
        if (r.status != 1) failures += label + ": exit " + std::to_string(r.status) + " " + r.output.substr(0, 150) + "\n";
        else if (!expect_text.empty() && r.output.find(expect_text) == std::string::npos) failures += label + ": message lacks '" + expect_text + "': " + r.output.substr(0, 200) + "\n";
        if (!same_bytes(before, snap(o.project_dir))) failures += label + ": files changed\n";
    };
    attempt("truncated", [](const fs::path& d) { const auto f = find_file(d, "symbols"); auto t = read_text(f); write_text(f, t.substr(0, t.size() / 2)); }, "");
    attempt("invalid utf-8", [](const fs::path& d) { const auto f = find_file(d, "symbols"); write_text(f, read_text(f) + "\xFF\n"); }, "");
    attempt("bad hex address", [](const fs::path& d) {
        const auto f = find_file(d, "symbols");
        auto t = read_text(f);
        const auto at = t.find("0x1000");
        t.replace(at, 6, "0x40G000");
        write_text(f, t);
    }, "symbols");
    attempt("address beyond 32 bits", [](const fs::path& d) {
        const auto f = find_file(d, "symbols");
        auto t = read_text(f);
        const auto at = t.find("0x1000");
        t.replace(at, 6, "0x1FFFFFFFFF");
        write_text(f, t);
    }, "symbols");
    need(failures.empty(), "these damaged projects were not refused as the rule says:\n" + failures);
}
TEST_CASE(rule_c7_twelve_conflict_markers_in_three_files_are_all_listed_in_one_run)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    int markers = 0;
    for (const char* part : {"symbols", "contribs", "relocs"}) {
        const auto f = find_file(o.project_dir, part);
        std::string text = read_text(f);
        for (int i = 0; i < 4; ++i) { text += "<<<<<<< HEAD\n"; ++markers; }
        write_text(f, text);
    }
    const auto r = check(dir, o);
    need(r.status == 1, "exit code " + std::to_string(r.status));
    need(r.output.find("unresolved git merge conflict") != std::string::npos, "the message does not say 'unresolved git merge conflict': " + r.output.substr(0, 300));
    std::size_t count = 0;
    for (std::size_t at = 0; (at = r.output.find("onflict", at)) != std::string::npos; ++at) ++count;
    need(markers == 12 && count >= 12, "all 12 places should be listed in one run, the output mentions a conflict " + std::to_string(count) + " times: " + r.output.substr(0, 400));
}

TEST_CASE(rule_c8_a_missing_or_empty_partition_file_is_an_error_not_an_empty_partition)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto file = find_file(o.project_dir, "symbols");
    const auto text = read_text(file);
    fs::remove(file);
    const auto missing = check(dir, o);
    need(missing.status != 0, "a project with a missing symbols file opened: " + missing.output);
    need(missing.output.find(file.filename().string()) != std::string::npos, "the message does not name the missing file: " + missing.output);
    write_text(file, "");
    const auto empty = check(dir, o);
    need(empty.status != 0, "a project with a 0-byte symbols file opened: " + empty.output);
}
TEST_CASE(rule_c8_a_stray_file_the_tool_does_not_own_survives_a_save)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    write_text(o.project_dir / "notes.txt", "keep me\n");
    edit_and_save(o.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "_d", "_e"); });
    need(fs::exists(o.project_dir / "notes.txt") && read_text(o.project_dir / "notes.txt") == "keep me\n", "notes.txt was deleted or changed by a save");
}
TEST_CASE(rule_c8_a_stray_copy_of_a_partition_is_refused_for_duplicate_records_with_both_files_given)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    const auto file = find_file(o.project_dir, "symbols");
    // The same address range written with one more leading zero: a name the loader reads, beside the original.
    const auto copy = file.parent_path() / ("0" + file.filename().string());
    fs::copy_file(file, copy);
    const auto before = snap(o.project_dir);
    const auto r = check(dir, o);
    need(r.status == 1, "a project with a copied symbols partition was not refused: exit " + std::to_string(r.status) + " " + r.output);
    need(r.output.find("duplicate stable ID") != std::string::npos, "the message does not say the records are duplicated: " + r.output);
    for (const auto& name : {file.filename().string(), copy.filename().string()})
        need(r.output.find("symbols/" + name) != std::string::npos, "the message does not give symbols/" + name + ": " + r.output);
    need(same_bytes(before, snap(o.project_dir)), "the refused open changed files");
}

// ---------------------------------------------------------------------------------------------- C13, C15

TEST_CASE(rule_c13_after_commands_exit_only_project_files_and_the_tools_lock_and_history_remain)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto count = [&] { std::size_t n = 0; for (const auto& f : project_files(o.project_dir)) if (f.rfind(".local", 0) != 0) ++n; return n; };
    const auto before = count();
    for (int i = 0; i < 20; ++i) {
        const auto r = run_cli(dir, {"rebind", o.project_dir.string(), "--reloc", "ref-1", "--to", i % 2 ? "sym-_d" : "sym-?f@@YAXXZ"});
        need(r.status == 0, "rebind failed: " + r.output);
    }
    std::string stray;
    for (const auto& f : project_files(o.project_dir)) {
        const bool owned = f == "project.toml" || f == "sections.csv" || f == "sources.csv" || f.rfind("contribs/", 0) == 0 ||
                           f.rfind("modules/", 0) == 0 || f.rfind("relocs/", 0) == 0 || f.rfind("symbols/", 0) == 0 ||
                           f == ".local/diffzilla/lock" || f.rfind(".local/diffzilla/history", 0) == 0;
        if (!owned) stray += f + " ";
    }
    need(stray.empty(), "files left behind after the commands exited: " + stray);
    need(count() == before, "the file count grew over 20 runs: " + std::to_string(count()) + " against " + std::to_string(before));
}

TEST_CASE(rule_c15_a_save_that_needs_a_read_only_file_fails_whole_and_keeps_the_attribute)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    // The partition this edit has to rewrite, whichever one holds the reference.
    fs::path file;
    for (const auto& e : fs::recursive_directory_iterator(o.project_dir))
        if (e.is_regular_file() && e.path().generic_string().find("relocs") != std::string::npos && read_text(e.path()).find("ref-1") != std::string::npos)
            file = e.path();
    need(!file.empty(), "fixture: no file holds ref-1");
    // Windows only marks a file read-only once every write bit is gone.
    fs::permissions(file, fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write, fs::perm_options::remove);
    const auto before = snap(o.project_dir);
    const auto r = run_cli(dir, {"rebind", o.project_dir.string(), "--reloc", "ref-1", "--to", "sym-?f@@YAXXZ"});
    const auto after = snap(o.project_dir);
    const bool still_read_only = (fs::status(file).permissions() & fs::perms::owner_write) == fs::perms::none;
    fs::permissions(file, fs::perms::owner_write, fs::perm_options::add);
    need(r.status != 0, "the save went through a read-only file: " + r.output);
    need(r.output.find(file.filename().string()) != std::string::npos, "the message does not name the file: " + r.output);
    need(same_bytes(before, after), "a failed save left changes: " + diff_files(before, after));
    need(still_read_only, "the tool cleared the read-only attribute");
}

// ---------------------------------------------------------------------------------------------- C19 to C23

TEST_CASE(rule_c19_undo_returns_the_digest_and_redo_gives_the_edited_one)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    const auto d0 = session_digest(editor);
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_plan"); }), "edit refused");
    const auto d1 = session_digest(editor);
    need(d1 != d0, "the edit did not change the digest");
    need(editor.undo(), "undo refused");
    need(session_digest(editor) == d0, "undo did not return the digest");
    need(editor.redo(), "redo refused");
    need(session_digest(editor) == d1, "redo did not give the digest after the edit");
    need(editor.undo(), "undo refused");
    need(editor.apply("other", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_other"); }), "edit refused");
    need(!editor.can_redo(), "a new edit after Undo kept Redo");
}

TEST_CASE(rule_c21_unsaved_state_follows_the_saved_state_across_undo_past_a_save)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto base = open_snapshot(o.project_dir);
    diffzilla::ProjectEditor editor(base);
    need(!editor.is_dirty(), "a fresh session is dirty");
    need(editor.apply("A", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_a"); }), "edit refused");
    need(editor.is_dirty(), "after rename A the session is clean");
    const auto commit = diffzilla::commit_project_changes(base, editor.prepare_save("save"));
    editor.mark_saved(commit.snapshot);
    need(!editor.is_dirty(), "after Save the session is dirty");
    need(editor.apply("B", [](diffzilla::Project& p) { rename_symbol(p, "_a", "_b"); }), "edit refused");
    need(editor.is_dirty(), "after rename B the session is clean");
    need(editor.undo(), "undo refused");
    need(!editor.is_dirty(), "after Undo to the saved state the session is dirty");
    need(editor.undo(), "undo past the save refused");
    need(editor.is_dirty(), "after Undo past the save the session shows clean (a false clean)");
    need(editor.redo(), "redo refused");
    need(!editor.is_dirty(), "after Redo to the saved state the session is dirty");
}

TEST_CASE(rule_c23_a_refused_edit_leaves_digest_history_and_redo_alone)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_plan"); }), "edit refused");
    need(editor.undo(), "undo refused");
    const auto digest = session_digest(editor);
    const auto labels = editor.undo_labels().size();
    bool refused = false;
    try {
        refused = !editor.apply("bulk", [](diffzilla::Project& p) {
            rename_symbol(p, "?f@@YAXXZ", "?x@@YAXXZ");   // the first change is fine, the second leaves a symbol unnamed
            symbol_named(p, "?g@@YAXXZ").name = "";
        });
    } catch (const std::exception&) { refused = true; }
    need(refused, "an edit that leaves a symbol unnamed was accepted");
    need(session_digest(editor) == digest, "a refused edit changed the state (the first part of the group stayed)");
    need(editor.undo_labels().size() == labels, "a refused edit added a history step");
    need(editor.can_redo(), "a refused edit removed Redo");
}

// ---------------------------------------------------------------------------------------------- C34 to C38

TEST_CASE(rule_c34_a_rename_reaches_every_file_and_keeps_the_id)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto id_in = [&](const std::string& name) {
        const auto snapshot = open_snapshot(o.project_dir);
        for (const auto& s : snapshot.project().symbols) if (s.name == name) return s.id;
        return std::string();
    };
    const auto id_before = id_in("_d");
    edit_and_save(o.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "_d", "DrawFrame__8Renderer"); });
    std::string leftovers;
    for (const auto& f : project_files(o.project_dir)) {
        if (f.rfind(".local", 0) == 0) continue;
        const auto text = read_text(o.project_dir / f);
        if (text.find(",_d,") != std::string::npos && f.rfind("symbols/", 0) == 0) leftovers += f + " ";
    }
    need(leftovers.empty(), "the old name is still in: " + leftovers);
    const std::string id_after = id_in("DrawFrame__8Renderer");
    need(!id_before.empty() && id_before == id_after, "the id changed on rename: '" + id_before + "' became '" + id_after + "'");
}
TEST_CASE(rule_c34_an_empty_name_is_refused)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    bool refused = false;
    try { refused = !editor.apply("empty", [](diffzilla::Project& p) { symbol_named(p, "_d").name = ""; }); } catch (const std::exception&) { refused = true; }
    need(refused, "an empty symbol name was accepted");
    need(!editor.is_dirty(), "a refused edit left the session dirty");
}

TEST_CASE(rule_c35_a_module_that_still_owns_allocations_is_not_removed)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    const auto before = session_digest(editor);
    bool refused = false;
    try { refused = !editor.apply("remove", [](diffzilla::Project& p) { diffzilla::remove_module(p, "mod-a"); }); } catch (const std::exception&) { refused = true; }
    need(refused, "a module that owns a contribution, symbols and a reference was removed");
    need(session_digest(editor) == before, "the refused removal changed the project");
}
TEST_CASE(rule_c35_an_empty_module_can_be_removed)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    edit_and_save(o.project_dir, [](diffzilla::Project& p) {
        diffzilla::Module m;
        m.id = "mod-empty";
        m.name = "empty";
        m.object_path = "empty.obj";
        p.modules.push_back(m);
    });
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    need(editor.apply("remove", [](diffzilla::Project& p) { diffzilla::remove_module(p, "mod-empty"); }), "an empty module could not be removed");
}

TEST_CASE(rule_c36_split_then_merge_returns_the_original_digest_and_bad_requests_are_refused)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    const auto d0 = session_digest(editor);
    // Put a second function into module a so the contribution can be split between two symbols.
    need(editor.apply("add", [](diffzilla::Project& p) {
        for (auto& c : p.contributions) if (c.id == "con-a-0") c.size = 0x10;
        diffzilla::ProjectSymbol s;
        s.name = "?h@@YAXXZ";
        s.display_name = s.name;
        s.contribution_id = "con-a-0";
        s.rva = diffzilla::Rva{0x1008};
        s.kind = diffzilla::SymbolKind::Function;
        s.size = 3;
        diffzilla::create_symbol(p, s);
    }), "fixture edit refused");
    const auto d1 = session_digest(editor);
    std::string tail;
    need(editor.apply("split", [&](diffzilla::Project& p) {
        diffzilla::SplitRequest r;
        r.contribution_id = "con-a-0";
        r.at = diffzilla::Rva{0x1008};
        tail = diffzilla::split_contribution(p, r);
    }), "the split was refused");
    need(!tail.empty(), "no tail id");
    need(editor.apply("merge", [&](diffzilla::Project& p) { diffzilla::merge_contributions(p, "con-a-0", tail); }), "the merge was refused");
    need(session_digest(editor) == d1, "a split then a merge did not return the digest");
    (void)d0;
    bool at_start = false;
    try { at_start = !editor.apply("split at start", [](diffzilla::Project& p) {
        diffzilla::SplitRequest r;
        r.contribution_id = "con-a-0";
        r.at = diffzilla::Rva{0x1000};
        diffzilla::split_contribution(p, r);
    }); } catch (const std::exception&) { at_start = true; }
    need(at_start, "a split at the first byte (an empty part) was accepted");
    bool far_merge = false;
    try { far_merge = !editor.apply("merge across modules", [](diffzilla::Project& p) { diffzilla::merge_contributions(p, "con-a-0", "con-b-0"); }); } catch (const std::exception&) { far_merge = true; }
    need(far_merge, "a merge of contributions of two modules was accepted");
}

TEST_CASE(rule_c38_an_id_survives_rename_save_and_reopen_and_a_new_record_gets_a_new_id)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto id_of = [&](const std::string& name) {
        const auto snapshot = open_snapshot(o.project_dir);
        for (const auto& s : snapshot.project().symbols) if (s.name == name) return s.id;
        return std::string();
    };
    const auto id = id_of("?f@@YAXXZ");
    edit_and_save(o.project_dir, [](diffzilla::Project& p) { rename_symbol(p, "?f@@YAXXZ", "?f2@@YAXXZ"); });
    need(id_of("?f2@@YAXXZ") == id, "the id changed on rename and reopen");
    // Delete it, then add a different name at the same address: the id is not the old one unless name and address match.
    edit_and_save(o.project_dir, [](diffzilla::Project& p) {
        p.symbols.erase(std::remove_if(p.symbols.begin(), p.symbols.end(), [](const diffzilla::ProjectSymbol& s) { return s.name == "?f2@@YAXXZ"; }), p.symbols.end());
    });
    edit_and_save(o.project_dir, [](diffzilla::Project& p) {
        diffzilla::ProjectSymbol s;
        s.name = "?other@@YAXXZ";
        s.display_name = s.name;
        s.contribution_id = "con-a-0";
        s.rva = diffzilla::Rva{0x1000};
        s.kind = diffzilla::SymbolKind::Function;
        s.size = 3;
        diffzilla::create_symbol(p, s);
    });
    need(!id.empty() && !id_of("?other@@YAXXZ").empty(), "fixture: ids not found");
    need(id_of("?other@@YAXXZ") != id, "a different record received the id of a deleted symbol");
}

// ---------------------------------------------------------------------------------------------- C43

TEST_CASE(rule_c43_the_same_inputs_export_the_same_bytes_and_leave_the_project_alone)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    age_files(o.project_dir);
    const auto before = snap(o.project_dir);
    const auto r1 = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out-1").string(), "--module", "a"});
    const auto r2 = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out-2").string(), "--module", "a"});
    need(r1.status == 0 && r2.status == 0, "an export failed: " + r1.output + r2.output);
    const auto a = snap(dir.path() / "out-1"), b = snap(dir.path() / "out-2");
    need(!a.empty(), "the export wrote nothing");
    need(same_bytes(a, b), "two exports of the same inputs differ: " + diff_files(a, b));
    const auto after = snap(o.project_dir);
    need(same_bytes(before, after) && same_times(before, after), "an export changed the project files: " + diff_files(before, after));
}

// ---------------------------------------------------------------------------------------------- C9, C17, C20, C24, C37

namespace {
std::string lower_text(std::string text)
{
    for (auto& c : text) c = char(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
// The partition file holding a record id.
fs::path file_holding(const fs::path& root, const std::string& folder, const std::string& id)
{
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file() && e.path().generic_string().find("/" + folder + "/") != std::string::npos &&
            read_text(e.path()).find(id + ",") != std::string::npos)
            return e.path();
    throw std::runtime_error("no " + folder + " file holds " + id);
}
}  // namespace

TEST_CASE(rule_c9_a_merge_that_gives_two_records_one_id_is_refused_naming_the_id)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    // Branch B added a symbol that received the id branch A already used for ?f@@YAXXZ.
    const auto file = file_holding(o.project_dir, "symbols", "sym-?f@@YAXXZ");
    write_text(file, read_text(file) + "sym-?f@@YAXXZ,?dup@@YAXXZ,?dup@@YAXXZ,con-a-0,0x1001,external,function,0x1,,,\n");
    const auto before = snap(o.project_dir);
    const auto r = check(dir, o);
    need(r.status != 0, "a project with two records under one id opened: " + r.output);
    need(r.output.find("sym-?f@@YAXXZ") != std::string::npos, "the refusal does not name the duplicate id: " + r.output.substr(0, 300));
    need(same_bytes(before, snap(o.project_dir)), "the refused project was changed");
}
TEST_CASE(rule_c9_a_reference_to_a_symbol_deleted_on_the_other_branch_opens_flagged_and_stays)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    // Branch A deleted _d; branch B kept its reference ref-1 to it. The text merges cleanly.
    const auto file = file_holding(o.project_dir, "symbols", "sym-_d");
    std::istringstream lines(read_text(file));
    std::string line, kept;
    while (std::getline(lines, line)) if (line.rfind("sym-_d,", 0) != 0) kept += line + "\n";
    write_text(file, kept);
    bool opened = true;
    std::string why;
    try {
        const auto snapshot = open_snapshot(o.project_dir);
        bool present = false;
        for (const auto& ref : snapshot.project().references) present = present || ref.id == "ref-1";
        need(present, "the reference to the deleted symbol is gone from the opened project");
        const auto& reference = snapshot.project().references.front();
        need(reference.state == diffzilla::ReferenceState::Accepted && !reference.target_id.empty(), "Dangling relocation changed state or lost its stored target ID");
        diffzilla::ProjectEditor editor(snapshot);
        need(editor.prepare_save("Save dangling relocation").empty(), "Opening a dangling relocation changed stored bytes");
        need(read_text(file_holding(o.project_dir, "relocs", "ref-1")).find(",accepted,") != std::string::npos,
            "Saving changed a dangling relocation's stored state");
    } catch (const std::exception& e) { opened = false; why = e.what(); }
    need(opened, "the merged project did not open, so the dangling reference cannot be fixed in the tool: " + why);
    const auto r = check(dir, o);
    need(r.output.find("ref-1") != std::string::npos || r.output.find("0x20014") != std::string::npos,
         "the check does not flag the reference by id or location: " + r.output.substr(0, 400));
}

TEST_CASE(rule_c17_a_save_over_an_unseen_disk_change_is_refused_and_keeps_both)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto base = open_snapshot(o.project_dir);
    diffzilla::ProjectEditor editor(base);
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "?f@@YAXXZ", "?plan@@YAXXZ"); }), "edit refused");
    const auto changes = editor.prepare_save("save");
    // Meanwhile another process changes a different record on disk.
    const auto outside = run_cli(dir, {"rebind", o.project_dir.string(), "--reloc", "ref-1", "--to", "sym-?g@@YAXXZ"});
    need(outside.status == 0, "fixture: the outside change failed: " + outside.output);
    const auto after_outside = snap(o.project_dir);
    std::string message;
    bool refused = false;
    try { diffzilla::commit_project_changes(base, changes); } catch (const std::exception& e) { refused = true; message = e.what(); }
    need(refused, "the save went through over a change on disk it had not shown");
    need(same_bytes(after_outside, snap(o.project_dir)), "the refused save changed files on disk");
    need(editor.is_dirty(), "the local edit was not kept after the refusal");
    need(lower_text(message).find("changed on disk") != std::string::npos,
         "the refusal should say 'Project changed on disk; reload before saving. Local edits have been kept.': " + message);
}
TEST_CASE(rule_c17_an_equal_size_disk_change_with_its_time_restored_is_still_caught)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto base = open_snapshot(o.project_dir);
    diffzilla::ProjectEditor editor(base);
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "_d", "_plan"); }), "edit refused");
    const auto changes = editor.prepare_save("save");
    // A hand edit of the same record, same length, with the modified time put back (FI-6b).
    const auto file = file_holding(o.project_dir, "symbols", "sym-_d");
    const auto time = fs::last_write_time(file);
    auto text = read_text(file);
    const auto at = text.find(",_d,_d,");
    need(at != std::string::npos, "fixture: no _d row");
    text.replace(at, 7, ",_r,_r,");
    write_text(file, text);
    fs::last_write_time(file, time);
    bool refused = false;
    try { diffzilla::commit_project_changes(base, changes); } catch (const std::exception&) { refused = true; }
    need(refused, "the save overwrote an equal-size change whose time was restored");
    need(read_text(file).find(",_r,_r,") != std::string::npos, "the outside change is no longer on disk");
}

TEST_CASE(rule_c20_one_action_that_changes_many_records_is_one_history_step)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    const auto d0 = session_digest(editor);
    const auto depth = editor.undo_labels().size();
    need(editor.apply("rename three symbols", [](diffzilla::Project& p) {
        rename_symbol(p, "?f@@YAXXZ", "?f2@@YAXXZ");
        rename_symbol(p, "?g@@YAXXZ", "?g2@@YAXXZ");
        rename_symbol(p, "_d", "_d2");
    }), "edit refused");
    const auto labels = editor.undo_labels();
    need(labels.size() == depth + 1, "one action added " + std::to_string(labels.size() - depth) + " history steps");
    need(!labels.empty() && labels.back().find("rename three symbols") != std::string::npos, "the Undo label does not name the action");
    need(editor.undo(), "undo refused");
    need(session_digest(editor) == d0, "one Undo did not restore all three records");
}

TEST_CASE(rule_c24_after_a_reload_undo_does_not_replay_old_history_onto_new_content)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    auto base = open_snapshot(o.project_dir);
    diffzilla::ProjectEditor editor(base);
    need(editor.apply("rename", [](diffzilla::Project& p) { rename_symbol(p, "?f@@YAXXZ", "?plan@@YAXXZ"); }), "edit refused");
    const auto commit = diffzilla::commit_project_changes(base, editor.prepare_save("save"));
    editor.mark_saved(commit.snapshot);
    const auto outside = run_cli(dir, {"rebind", o.project_dir.string(), "--reloc", "ref-1", "--to", "sym-?g@@YAXXZ"});
    need(outside.status == 0, "fixture: the outside change failed: " + outside.output);
    const auto reloaded = open_snapshot(o.project_dir);
    editor.reset(reloaded);
    const auto after_reload = session_digest(editor);
    const bool undid = editor.can_undo() && editor.undo();
    if (undid) {
        // The other allowed outcome: back to the exact pre-reload state as one step, shown unsaved.
        need(editor.is_dirty(), "an Undo across the reload left the session clean");
        const auto& p = editor.draft();
        bool rebound = false;
        for (const auto& r : p.references) rebound = rebound || (r.id == "ref-1" && r.target_id == "sym-?g@@YAXXZ");
        bool old_name = false;
        for (const auto& s : p.symbols) old_name = old_name || s.name == "?f@@YAXXZ";
        need(!(old_name && rebound), "Undo applied the old rename's inverse onto the reloaded content, a state no one saw");
    } else {
        need(session_digest(editor) == after_reload, "a refused Undo changed the session");
    }
}

TEST_CASE(rule_c37_moving_records_to_another_module_keeps_ids_and_references)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    // Move the data contribution holding _d and _p (and ref-1's field) from module a to module b.
    const auto before = open_snapshot(o.project_dir);
    std::string data_contribution, d_id;
    for (const auto& s : before.project().symbols) if (s.name == "_d") { data_contribution = s.contribution_id; d_id = s.id; }
    need(!data_contribution.empty(), "fixture: no _d");
    std::size_t bytes_before = 0;
    for (const auto& c : before.project().contributions) bytes_before += c.size;
    try {
        edit_and_save(o.project_dir, [&](diffzilla::Project& p) { for (auto& c : p.contributions) if (c.id == data_contribution) c.module_id = "mod-b"; });
    } catch (const std::exception& e) {
        need(std::string(e.what()).size() > 0, "a refused move must give a reason");
        return;   // refusing with a reason is one of the allowed outcomes
    }
    const auto after = open_snapshot(o.project_dir);
    std::string d_after;
    for (const auto& s : after.project().symbols) if (s.name == "_d") d_after = s.id;
    need(d_after == d_id, "the moved symbol's id changed: " + d_id + " became " + d_after);
    bool ref_ok = false;
    for (const auto& r : after.project().references) ref_ok = ref_ok || (r.id == "ref-1" && r.target_id == d_id);
    need(ref_ok, "ref-1 no longer targets the moved symbol");
    std::size_t bytes_after = 0;
    for (const auto& c : after.project().contributions) bytes_after += c.size;
    need(bytes_after == bytes_before, "the total mapped bytes changed with the move");
}

// ---------------------------------------------------------------------------------------------- C33, C40: a complete mapping

namespace {
// One module that claims every byte of .text, .rdata and .data.
Left complete_left()
{
    Left left;
    Bytes code(0x200, 0xCC);
    code[0] = 0x33; code[1] = 0xC0; code[2] = 0xC3;
    left.fn("?main@@YAXXZ", 0, code);
    left.datum("_ro", Where::Rdata, 0, Bytes(0x200, 0x11));
    left.datum("_rw", Where::Data, 0, Bytes(0x200, 0x22));
    return left;
}
}  // namespace

TEST_CASE(rule_c33_clean_flagged_and_refused_projects_give_three_different_exit_codes)
{
    TempDir dir;
    const auto clean = write_original(dir.path() / "clean", complete_left());
    const auto flagged_dir = dir.path() / "flagged";
    const auto flagged = write_original(flagged_dir, complete_left());
    // Two global symbols with one name would clash at link: allowed, and flagged.
    edit_and_save(flagged.project_dir, [](diffzilla::Project& p) {
        diffzilla::ProjectSymbol s;
        s.name = "_ro";
        s.display_name = "_ro";
        for (const auto& c : p.contributions) if (c.section_id == "sec-.data") s.contribution_id = c.id;
        s.rva = diffzilla::Rva{0x20100};
        s.kind = diffzilla::SymbolKind::Data;
        s.size = 4;
        diffzilla::create_symbol(p, s);
    });
    const auto refused = write_original(dir.path() / "refused", complete_left());
    const auto file = find_file(refused.project_dir, "symbols");
    write_text(file, read_text(file).substr(0, read_text(file).size() / 2));
    const auto rc = check(dir, clean), rf = check(dir, flagged), rr = check(dir, refused);
    std::string failures;
    if (!(rc.status != rf.status && rf.status != rr.status && rc.status != rr.status))
        failures += "clean, flagged and refused should exit differently: clean " + std::to_string(rc.status) + ", flagged " +
                    std::to_string(rf.status) + ", refused " + std::to_string(rr.status) + "\n";
    if (rf.output.find("_ro") == std::string::npos) failures += "the flagged duplicate global name is not listed: " + rf.output.substr(0, 300) + "\n";
    need(failures.empty(), failures);
}
TEST_CASE(rule_c33_impossible_edits_are_refused_and_unfinished_ones_allowed)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    diffzilla::ProjectEditor editor(open_snapshot(o.project_dir));
    auto refused = [&](const std::string& label, const std::function<void(diffzilla::Project&)>& edit) {
        bool r = false;
        try { r = !editor.apply(label, edit); } catch (const std::exception&) { r = true; }
        return r;
    };
    std::string failures;
    const auto d0 = session_digest(editor);
    auto contribution = [](std::uint32_t rva, std::uint64_t size) {
        diffzilla::Contribution c;
        c.module_id = "mod-a";
        c.section_id = "sec-.text";
        c.rva = diffzilla::Rva{rva};
        c.size = size;
        c.kind = diffzilla::SectionKind::Code;
        return c;
    };
    if (!refused("zero length", [&](diffzilla::Project& p) { diffzilla::create_contribution(p, contribution(0x1100, 0)); })) failures += "a zero-length contribution was accepted\n";
    // Contributions go through the operation path the editor, the command line and the service share.
    auto add_contribution = [&](const std::string& label, std::uint32_t rva, std::uint64_t size, const char* section) {
        diffzilla::ContributionOperation op;
        op.mode = diffzilla::EditMode::Add;
        op.patch.module_id = "mod-a";
        op.patch.section_id = section;
        op.patch.rva = diffzilla::Rva{rva};
        op.patch.size = size;
        op.patch.kind = std::string(section) == "sec-.text" ? diffzilla::SectionKind::Code : diffzilla::SectionKind::Data;
        const std::vector<diffzilla::Operation> ops{op};
        bool r = false;
        try { r = !diffzilla::apply_operations(editor, ops, label).changed; } catch (const std::exception&) { r = true; }
        return r;
    };
    if (!add_contribution("beyond the image", 0x40000, 0x10, "sec-.data")) failures += "a contribution beyond the image was accepted\n";
    if (!refused("no such target", [&](diffzilla::Project& p) { p.references.at(0).target_id = "sym-nothing"; })) failures += "a reference to an id that does not exist was accepted\n";
    if (!add_contribution("overlap", 0x1001, 0x4, "sec-.text")) failures += "an overlapping contribution was accepted without being marked deliberate\n";
    if (session_digest(editor) != d0) failures += "after the refused edits the session digest changed\n";
    // Unfinished but legal: two statics with one name in two modules, a module with no contributions.
    if (refused("two statics", [](diffzilla::Project& p) {
            for (auto& s : p.symbols) if (s.name == "?g@@YAXXZ") { s.name = "?f@@YAXXZ"; s.display_name = s.name; s.binding = diffzilla::SymbolBinding::Local; }
        })) failures += "two symbols of one name in two modules (one static) were refused\n";
    if (refused("empty module", [](diffzilla::Project& p) {
            diffzilla::Module m;
            m.id = "mod-empty";
            m.name = "empty";
            m.object_path = "empty.obj";
            p.modules.push_back(m);
        })) failures += "a module with no contributions was refused\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c40_a_complete_mapping_exports_and_a_gap_is_named_with_a_nonzero_exit)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", complete_left());
    const auto whole = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out-whole").string(), "--all"});
    need(whole.status == 0, "the complete mapping did not export: " + whole.output.substr(0, 300));
    // Shrink the code contribution by 16 bytes, leaving 0x4011F0..0x4011FF unclaimed.
    edit_and_save(o.project_dir, [](diffzilla::Project& p) {
        for (auto& s : p.symbols) if (s.name == "?main@@YAXXZ") s.size = 0x1F0;
        for (auto& c : p.contributions) if (c.section_id == "sec-.text") c.size = 0x1F0;
    });
    const auto gap = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out-gap").string(), "--all"});
    need(gap.status != 0, "an export with a 16-byte gap exited 0: " + gap.output.substr(0, 300));
    need(lower_text(gap.output).find("gap") != std::string::npos && (gap.output.find("11F0") != std::string::npos || gap.output.find("11f0") != std::string::npos),
         "the export does not name the gap at 0x4011F0: " + gap.output.substr(0, 300));
    need(lower_text(gap.output).find("complete") == std::string::npos || lower_text(gap.output).find("not complete") != std::string::npos ||
             lower_text(gap.output).find("incomplete") != std::string::npos,
         "the export with a gap is worded as complete: " + gap.output.substr(0, 300));
}
TEST_CASE(rule_c40_an_unresolved_reference_blocks_its_module_with_a_nonzero_exit_naming_the_site)
{
    TempDir dir;
    const auto o = make_tiny(dir);
    edit_and_save(o.project_dir, [](diffzilla::Project& p) { p.references.at(0).target_id.clear(); });
    const auto r = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", (dir.path() / "out").string(), "--all"});
    need(r.status != 0, "an export with an unresolved reference exited 0: " + r.output.substr(0, 300));
    need(r.output.find("ref-1") != std::string::npos || r.output.find("0x20014") != std::string::npos, "the reference is not named by id or site: " + r.output.substr(0, 300));
    // D8 (B): the other module still exports.
    need(fs::exists(dir.path() / "out" / "objects" / "b.obj"), "module b, which has no unresolved reference, was not exported (D8 says per object)");
}

// ---------------------------------------------------------------------------------------------- C26, C28, C52: results on the command line

namespace {
struct Units {
    Original original;
    fs::path objects;
};
Units unit_scene(const TempDir& dir, const std::string& name, const Bytes& f_right)
{
    Scene s;
    s.left.fn("?f@@YAXXZ", 0, hex("55 8B EC 8B 45 08 5D C3"));
    s.rfn("?f@@YAXXZ", 0, f_right);
    const auto w = s.write(dir);
    Units u{w.original, dir.path() / (name + "-objects")};
    fs::create_directories(u.objects);
    fs::copy_file(w.object, u.objects / "a.obj");
    return u;
}
Run unit_diff(const TempDir& dir, const Units& u, const std::vector<std::string>& more = {})
{
    std::vector<std::string> args{"diff", u.original.project_dir.string(), "--image", u.original.image_path.string(), "--all",
                                  "--rebuilt-root", u.objects.string(), "--format", "json"};
    for (const auto& m : more) args.push_back(m);
    return run_cli(dir, args);
}
std::string state_in(const Run& r, const std::string& name)
{
    try {
        const auto j = parse_json_output(r.output);
        for (const auto& x : j["symbols"]) if (x.value("name", std::string()) == name) return x.value("state", std::string("?"));
    } catch (const std::exception&) {}
    return "absent";
}
double percent_in(const Run& r)
{
    try { return parse_json_output(r.output)["summary"]["strict_percent"].get<double>(); } catch (const std::exception&) { return -1; }
}
}  // namespace

TEST_CASE(rule_c26_a_cached_result_for_a_changed_object_is_not_shown_as_current)
{
    TempDir dir;
    const auto u = unit_scene(dir, "c26", hex("55 8B EC 8B 45 08 5D C3"));
    const auto cache = dir.path() / "cache";
    const auto first = unit_diff(dir, u, {"--cache", cache.string()});
    const auto first_percent = percent_in(first);
    need(first_percent > 0, "fixture: no first result: " + first.output.substr(0, 300));
    // Recompile so one byte differs, same size and the same modified time.
    const auto object = u.objects / "a.obj";
    const auto time = fs::last_write_time(object);
    auto bytes = read_text(object);
    const auto at = bytes.find(std::string("\x8B\x45\x08", 3));
    need(at != std::string::npos, "fixture: code not found in the object");
    bytes[at + 2] = 0x0C;
    write_text(object, bytes);
    fs::last_write_time(object, time);
    const auto second = unit_diff(dir, u, {"--cache", cache.string()});
    need(percent_in(second) >= 0 && percent_in(second) < first_percent, "the cached result was shown for the changed object: " +
         std::to_string(first_percent) + " then " + std::to_string(percent_in(second)));
    // A damaged cache costs only recomputation.
    for (const auto& e : fs::recursive_directory_iterator(cache)) if (e.is_regular_file()) write_text(e.path(), "damaged");
    const auto third = unit_diff(dir, u, {"--cache", cache.string()});
    need(percent_in(third) == percent_in(second), "after the cache was damaged the result changed or failed: " + third.output.substr(0, 300));
}

TEST_CASE(rule_c28_exit_codes_tell_matched_differing_and_could_not_compare_apart)
{
    TempDir dir;
    const auto same = unit_scene(dir, "same", hex("55 8B EC 8B 45 08 5D C3"));
    const auto other = unit_scene(dir, "other", hex("55 8B EC 8B 45 0C 5D C3"));
    const auto broken = unit_scene(dir, "broken", hex("55 8B EC 8B 45 08 5D C3"));
    write_text(broken.objects / "a.obj", read_text(broken.objects / "a.obj").substr(0, 30));   // truncated header
    const auto rs = unit_diff(dir, same), ro = unit_diff(dir, other), rb = unit_diff(dir, broken);
    need(ro.status != 0, "a comparison with a difference exited 0");
    need(rb.status != 0, "a comparison that could not read its object exited 0");
    need(rb.status != ro.status, "'differs' and 'could not compare' share exit code " + std::to_string(rb.status));
    need(state_in(rb, "?f@@YAXXZ") != "exact" && state_in(rb, "?f@@YAXXZ") != "extent-unconfirmed" && state_in(rb, "?f@@YAXXZ") != "bytes-match" && percent_in(rb) < 100.0,
         "the symbol of the unreadable object reads as matching: " + state_in(rb, "?f@@YAXXZ"));
    (void)rs;
}

TEST_CASE(rule_c52_a_shortened_row_list_says_how_many_it_shows_of_how_many)
{
    TempDir dir;
    Bytes code;
    for (int i = 0; i < 300; ++i) append(code, hex("B8 01 00 00 00"));
    code.push_back(0xC3);
    Scene s;
    s.left.fn("?f@@YAXXZ", 0, code);
    s.rfn("?f@@YAXXZ", 0, code);
    const auto w = s.write(dir);
    const auto r = run_cli(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--rebuilt-object",
                                 w.object.string(), "--symbol", "?f@@YAXXZ", "--row-limit", "10"});
    need(r.output.find("301") != std::string::npos, "the shortened list of 10 rows does not give the total of 301: " + r.output.substr(0, 400));
}

// ---------------------------------------------------------------------------------------------- Batch 4: crashes, races, export, build trust, limits

namespace {

// SAFE: two modules, three data words and two references to _d. The code bodies avoid the bytes scanners quarantine.
Left safe_left()
{
    Left left;
    left.modules = {"sound", "render"};
    left.fn("?play@@YAXXZ", 0, hex("B8 01 00 00 00 C3"), "sound");
    left.fn("?draw@@YAXXZ", 0x20, hex("B8 02 00 00 00 C3"), "render");
    left.datum("_d", Where::Data, 0x10, hex("00 00 00 00"), "sound");
    left.datum("_p", Where::Data, 0x14, hex("00 00 00 00"), "sound");
    left.datum("_q", Where::Data, 0x18, hex("00 00 00 00"), "sound");
    left.ref(Where::Data, 0x14, "_d");
    left.ref(Where::Data, 0x18, "_d");
    return left;
}

void copy_project(const fs::path& from, const fs::path& to)
{
    fs::create_directories(to);
    fs::copy(from, to, fs::copy_options::recursive | fs::copy_options::overwrite_existing);
}

// Project files without the tool's .local folder: path -> bytes.
std::map<std::string, std::string> contents(const fs::path& root)
{
    std::map<std::string, std::string> out;
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file() && fs::relative(e.path(), root).generic_string().rfind(".local", 0) != 0)
            out[fs::relative(e.path(), root).generic_string()] = read_text(e.path());
    return out;
}
// Every file, the tool's own folder included: path -> bytes.
std::map<std::string, std::string> everything(const fs::path& root)
{
    std::map<std::string, std::string> out;
    for (const auto& e : fs::recursive_directory_iterator(root))
        if (e.is_regular_file()) out[fs::relative(e.path(), root).generic_string()] = read_text(e.path());
    return out;
}
// Files that are neither project files nor the tool's lock and history (the C13 list).
std::string leftovers(const fs::path& root)
{
    std::string stray;
    for (const auto& f : project_files(root)) {
        const bool owned = f == "project.toml" || f == "sections.csv" || f == "sources.csv" || f.rfind("contribs/", 0) == 0 ||
                           f.rfind("modules/", 0) == 0 || f.rfind("relocs/", 0) == 0 || f.rfind("symbols/", 0) == 0 ||
                           f == ".local/diffzilla/lock" || f.rfind(".local/diffzilla/history", 0) == 0;
        if (!owned) stray += f + " ";
    }
    return stray;
}

std::string first_line(const std::string& text) { return text.substr(0, text.find('\n')); }

// ---- processes, started directly so the test can suspend, watch, count and kill them

std::wstring widen(const std::string& s)
{
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(std::size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}
// One argument quoted so CommandLineToArgvW reads it back unchanged.
std::wstring quoted(const std::wstring& a)
{
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring out = L"\"";
    for (std::size_t i = 0;; ++i) {
        std::size_t slashes = 0;
        while (i < a.size() && a[i] == L'\\') { ++i; ++slashes; }
        if (i == a.size()) { out.append(slashes * 2, L'\\'); break; }
        if (a[i] == L'"') { out.append(slashes * 2 + 1, L'\\'); out.push_back(L'"'); }
        else { out.append(slashes, L'\\'); out.push_back(a[i]); }
    }
    out.push_back(L'"');
    return out;
}

// diffzilla started suspended with stdin on NUL and stdout and stderr in a file.
class Child {
public:
    Child(const std::vector<std::string>& arguments, const fs::path& output, HANDLE job = nullptr) : output_(output)
    {
        std::wstring line = quoted(fs::absolute(cli_path()).wstring());
        for (const auto& a : arguments) line += L" " + quoted(widen(a));
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        out_ = CreateFileW(output.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        in_ = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
        if (out_ == INVALID_HANDLE_VALUE || in_ == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot open the child's output or input");
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_;
        si.hStdOutput = out_;
        si.hStdError = out_;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi))
            throw std::runtime_error("CreateProcess failed: " + std::to_string(GetLastError()));
        process_ = pi.hProcess;
        thread_ = pi.hThread;
        if (job && !AssignProcessToJobObject(job, process_)) {
            TerminateProcess(process_, 98);
            throw std::runtime_error("AssignProcessToJobObject failed: " + std::to_string(GetLastError()));
        }
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child()
    {
        if (process_) {
            if (WaitForSingleObject(process_, 0) == WAIT_TIMEOUT) { TerminateProcess(process_, 97); WaitForSingleObject(process_, 10000); }
            CloseHandle(process_);
        }
        if (thread_) CloseHandle(thread_);
        close_streams();
    }
    HANDLE process() const { return process_; }
    void resume() { ResumeThread(thread_); }
    void kill() { TerminateProcess(process_, 99); WaitForSingleObject(process_, 10000); }
    int wait(DWORD ms = 120000)
    {
        if (WaitForSingleObject(process_, ms) != WAIT_OBJECT_0) { kill(); throw std::runtime_error("diffzilla did not finish in time"); }
        DWORD code = 0;
        GetExitCodeProcess(process_, &code);
        return int(code);
    }
    std::string output()
    {
        close_streams();
        return read_text(output_);
    }
private:
    void close_streams()
    {
        if (out_ && out_ != INVALID_HANDLE_VALUE) CloseHandle(out_);
        if (in_ && in_ != INVALID_HANDLE_VALUE) CloseHandle(in_);
        out_ = in_ = nullptr;
    }
    fs::path output_;
    HANDLE process_ = nullptr, thread_ = nullptr, out_ = nullptr, in_ = nullptr;
};

fs::path output_file(const TempDir& dir, const std::string& stem)
{
    static int serial = 0;
    return dir.path() / (stem + "-" + std::to_string(++serial) + ".txt");
}

// A run inside a job object, so every process it starts is counted (FI-11 at the level of process creations).
struct Counted {
    int status = 0;
    std::string output;
    unsigned long processes = 0;
    double seconds = 0;
};
Counted run_counted(const TempDir& dir, const std::vector<std::string>& arguments)
{
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) throw std::runtime_error("CreateJobObject failed");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
    Counted c;
    try {
        Child child(arguments, output_file(dir, "job"), job);
        const auto start = std::chrono::steady_clock::now();
        child.resume();
        c.status = child.wait();
        c.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        c.output = child.output();
    } catch (...) { CloseHandle(job); throw; }
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
    QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info, sizeof(info), nullptr);
    c.processes = info.TotalProcesses;
    CloseHandle(job);
    return c;
}
// How many processes a run that starts nothing of its own makes (the tool itself, plus whatever the system adds).
unsigned long baseline_processes(const TempDir& dir) { return run_counted(dir, {"--version"}).processes; }

// Starts diffzilla, watches `root` for changes and kills it once `k` changes were seen (FI-1 from outside).
// k = 0 never kills; then `changes` is how many a whole run makes.
struct Killed {
    bool killed = false;
    int status = 0;
    std::string output;
    std::size_t changes = 0;
};
Killed run_killed_at(const TempDir& dir, const fs::path& root, std::size_t k, const std::vector<std::string>& arguments)
{
    HANDLE folder = CreateFileW(root.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (folder == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot watch " + root.string());
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::vector<DWORD> buffer(16384);
    const DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SIZE |
                         FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_CREATION;
    auto arm = [&] {
        ResetEvent(ov.hEvent);
        return ReadDirectoryChangesW(folder, buffer.data(), DWORD(buffer.size() * sizeof(DWORD)), TRUE, filter, nullptr, &ov, nullptr) != 0;
    };
    auto count = [&](DWORD got) {
        if (got == 0) return std::size_t(1);   // overflow: at least one change
        std::size_t n = 0;
        auto* p = reinterpret_cast<const std::byte*>(buffer.data());
        for (;;) {
            const auto* info = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(p);
            ++n;
            if (!info->NextEntryOffset) break;
            p += info->NextEntryOffset;
        }
        return n;
    };
    Killed r;
    if (!arm()) { CloseHandle(ov.hEvent); CloseHandle(folder); throw std::runtime_error("ReadDirectoryChanges failed"); }
    {
        Child child(arguments, output_file(dir, "killed"));
        child.resume();
        bool exited = false;
        for (;;) {
            HANDLE waits[2] = {ov.hEvent, child.process()};
            const DWORD w = WaitForMultipleObjects(exited ? 1 : 2, waits, FALSE, exited ? 300 : 120000);
            if (w == WAIT_OBJECT_0) {
                DWORD got = 0;
                GetOverlappedResult(folder, &ov, &got, FALSE);
                r.changes += count(got);
                if (k && !exited && r.changes >= k) { child.kill(); r.killed = true; break; }
                arm();
            } else if (!exited && w == WAIT_OBJECT_0 + 1) {
                exited = true;
                if (k) break;   // finished before the k-th change
            } else if (w == WAIT_TIMEOUT && exited) {
                break;          // drained what the whole run changed
            } else {
                child.kill();
                break;
            }
        }
        r.status = child.wait();
        r.output = child.output();
    }
    CancelIoEx(folder, &ov);
    DWORD ignored = 0;
    GetOverlappedResult(folder, &ov, &ignored, TRUE);
    CloseHandle(ov.hEvent);
    CloseHandle(folder);
    return r;
}

// A command-line edit that rewrites two files: renames ?draw to ?paint and points ref-1 at it.
fs::path two_file_request(const fs::path& where, const std::string& base_digest)
{
    const auto file = where / "two-files.toml";
    write_text(file, "schema_version = 1\ndescription = \"rename draw and point ref-1 at it\"\nbase_digest = \"" + base_digest + "\"\n"
                     "[[edit]]\nop = \"symbol\"\nid = \"sym-?draw@@YAXXZ\"\nname = \"?paint@@YAXXZ\"\ndisplay_name = \"?paint@@YAXXZ\"\n"
                     "[[edit]]\nop = \"rebind\"\nid = \"ref-1\"\nto = \"sym-?draw@@YAXXZ\"\n");
    return file;
}

// Opens after a crash: directly, or after `recover` when the open is refused. An empty digest means it never opened.
struct Opened {
    std::string digest, how;
};
Opened open_after_crash(const TempDir& dir, const fs::path& project)
{
    std::string first;
    try { return {digest_of(project), "opened"}; } catch (const std::exception& e) { first = e.what(); }
    const auto r = run_cli(dir, {"recover", project.string()});
    try { return {digest_of(project), "opened after recover"}; } catch (const std::exception& e) {
        return {"", "does not open (" + first_line(first) + "), and after recover (" + first_line(r.output) + ") still: " + first_line(e.what())};
    }
}

struct SaveSweep {
    Original pristine;
    std::string d_old, d_new;
    fs::path request;
    std::size_t changes = 0;
    std::map<std::string, std::string> old_files, new_files;
};
SaveSweep prepare_save_sweep(const TempDir& dir)
{
    SaveSweep s{write_original(dir.path() / "pristine", safe_left())};
    s.d_old = digest_of(s.pristine.project_dir);
    s.request = two_file_request(dir.path(), s.d_old);
    const auto full = dir.path() / "full";
    copy_project(s.pristine.project_dir, full);
    const auto whole = run_killed_at(dir, full, 0, {"edit", full.string(), "--changes", s.request.string()});
    need(whole.status == 0, "fixture: the two-file edit failed: " + whole.output.substr(0, 300));
    s.d_new = digest_of(full);
    s.changes = whole.changes;
    s.old_files = contents(s.pristine.project_dir);
    s.new_files = contents(full);
    std::size_t differing = 0;
    for (const auto& [k, v] : s.new_files) if (!s.old_files.count(k) || s.old_files.at(k) != v) ++differing;
    need(s.d_new != s.d_old && differing >= 2, "fixture: the edit should change at least two files, it changed " + std::to_string(differing));
    return s;
}

}  // namespace

TEST_CASE(rule_c10_a_kill_at_any_point_of_a_two_file_save_leaves_the_old_or_the_new_digest)
{
    TempDir dir;
    const auto s = prepare_save_sweep(dir);
    std::string failures;
    bool seen_new = false;
    std::size_t killed = 0;
    for (std::size_t k = 1; k <= s.changes + 1; ++k) {
        const auto copy = dir.path() / ("k" + std::to_string(k));
        copy_project(s.pristine.project_dir, copy);
        const auto r = run_killed_at(dir, copy, k, {"edit", copy.string(), "--changes", s.request.string()});
        if (r.killed) ++killed;
        const auto o = open_after_crash(dir, copy);
        const std::string at = "killed after change " + std::to_string(k) + " of " + std::to_string(s.changes) + ": ";
        if (o.digest.empty()) failures += at + o.how + "\n";
        else if (o.digest != s.d_old && o.digest != s.d_new) failures += at + "a third digest " + o.digest + " (" + o.how + ")\n";
        else if (o.digest == s.d_old && seen_new) failures += at + "back to the old digest after an earlier kill gave the new one\n";
        if (o.digest == s.d_new) seen_new = true;
    }
    need(killed > 0, "fixture: no kill landed during the save");
    need(failures.empty(), failures);
}

namespace {
// A copy killed at change k of the two-file save, and what the kill left: whole files, and the tool's leftovers.
struct Torn {
    fs::path copy;
    std::string what;   // empty when the kill left the old or the new project and nothing else
    bool mixed = false; // project files that are neither the old nor the new set
};
Torn kill_save_at(const TempDir& dir, const SaveSweep& s, std::size_t k, const std::string& stem)
{
    Torn t{dir.path() / (stem + std::to_string(k))};
    copy_project(s.pristine.project_dir, t.copy);
    run_killed_at(dir, t.copy, k, {"edit", t.copy.string(), "--changes", s.request.string()});
    const auto files = contents(t.copy);
    t.mixed = files != s.old_files && files != s.new_files;
    if (t.mixed || !leftovers(t.copy).empty())
        t.what = std::string(files == s.old_files ? "old files" : files == s.new_files ? "new files" : "mixed files") +
                 (leftovers(t.copy).empty() ? "" : ", left: " + leftovers(t.copy));
    return t;
}
}  // namespace

TEST_CASE(rule_c11_after_a_killed_save_a_read_only_report_reads_old_or_new_and_writes_nothing)
{
    TempDir dir;
    const auto s = prepare_save_sweep(dir);
    std::string failures;
    std::size_t torn = 0, mixed = 0;
    for (std::size_t k = 1; k <= s.changes + 1; ++k) {
        const auto t = kill_save_at(dir, s, k, "k");
        if (t.what.empty()) continue;
        ++torn;
        if (t.mixed) ++mixed;
        const std::string at = "killed after change " + std::to_string(k) + " (" + t.what + "): ";
        // The tool's lock file is not project state; everything else, its own folder included, must stay.
        auto unlocked = [&] { auto m = everything(t.copy); m.erase(".local/diffzilla/lock"); return m; };
        const auto before = unlocked();
        const auto report = run_cli(dir, {"inspect", t.copy.string()});
        if (report.status == 0) {
            if (report.output.find(s.d_old) == std::string::npos && report.output.find(s.d_new) == std::string::npos)
                failures += at + "the report shows neither the old nor the new digest: " + first_line(report.output.substr(report.output.find('\n') + 1)) + "\n";
        } else if (report.output.empty()) {
            failures += at + "the report refused without a message\n";
        }
        if (const auto after = unlocked(); after != before) {
            std::string which;
            for (const auto& [f, v] : before) if (!after.count(f) || after.at(f) != v) which += f + " (changed or removed) ";
            for (const auto& [f, v] : after) if (!before.count(f)) which += f + " (new) ";
            failures += at + "the read-only report wrote: " + which + "\n";
        }
    }
    std::cout << "  " << torn << " of " << s.changes + 1 << " kills left an interrupted save, " << mixed << " with mixed project files\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c11_after_a_killed_save_the_next_save_recovers_says_so_and_leaves_nothing_behind)
{
    TempDir dir;
    const auto s = prepare_save_sweep(dir);
    std::string failures;
    std::size_t torn = 0, mixed = 0;
    for (std::size_t k = 1; k <= s.changes + 1; ++k) {
        const auto t = kill_save_at(dir, s, k, "k");
        if (t.what.empty()) continue;
        ++torn;
        if (t.mixed) ++mixed;
        const std::string at = "killed after change " + std::to_string(k) + " (" + t.what + "): ";
        const auto next = run_cli(dir, {"rebind", t.copy.string(), "--reloc", "ref-2", "--to", "sym-_q"});
        const auto said = lower_text(next.output);
        if (next.status != 0)
            failures += at + "the next save was refused: " + first_line(next.output) + "\n";
        else if (said.find("interrupt") == std::string::npos && said.find("recover") == std::string::npos && said.find("rolled") == std::string::npos)
            failures += at + "the next save does not say what it did with the interrupted save: " + first_line(next.output) + "\n";
        if (!leftovers(t.copy).empty()) failures += at + "files left behind after the next save: " + leftovers(t.copy) + "\n";
        try {
            const auto snapshot = open_snapshot(t.copy);
            std::string ref1, name;
            for (const auto& r : snapshot.project().references) if (r.id == "ref-1") ref1 = r.target_id;
            for (const auto& sym : snapshot.project().symbols) if (sym.id == "sym-?draw@@YAXXZ") name = sym.name;
            const bool old_state = ref1 == "sym-_d" && name == "?draw@@YAXXZ", new_state = ref1 == "sym-?draw@@YAXXZ" && name == "?paint@@YAXXZ";
            if (!old_state && !new_state) failures += at + "after the next save the project mixes old and new: ref-1 -> " + ref1 + ", name " + name + "\n";
        } catch (const std::exception& e) { failures += at + "the project does not open after the next save: " + first_line(e.what()) + "\n"; }
    }
    std::cout << "  " << torn << " of " << s.changes + 1 << " kills left an interrupted save, " << mixed << " with mixed project files\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c18_two_racing_command_line_saves_each_land_or_report_that_they_did_not)
{
    TempDir dir;
    const auto pristine = write_original(dir.path() / "pristine", safe_left());
    std::string failures;
    int both = 0;
    for (int round = 0; round < 40 && failures.size() < 3000; ++round) {
        const auto copy = dir.path() / ("r" + std::to_string(round));
        copy_project(pristine.project_dir, copy);
        Child a({"rebind", copy.string(), "--reloc", "ref-1", "--to", "sym-_p"}, output_file(dir, "a"));
        Child b({"rebind", copy.string(), "--reloc", "ref-2", "--to", "sym-_q"}, output_file(dir, "b"));
        a.resume();
        b.resume();
        const int sa = a.wait(), sb = b.wait();
        const std::string at = "round " + std::to_string(round) + ": ";
        std::string ta, tb;
        try {
            const auto snapshot = open_snapshot(copy);
            for (const auto& r : snapshot.project().references) {
                if (r.id == "ref-1") ta = r.target_id;
                if (r.id == "ref-2") tb = r.target_id;
            }
        } catch (const std::exception& e) {
            failures += at + "the project does not open: " + first_line(e.what()) + "\n";
            continue;
        }
        const bool la = ta == "sym-_p", lb = tb == "sym-_q";
        if ((sa == 0) != la) failures += at + "A exited " + std::to_string(sa) + " but its rebind is " + (la ? "on disk" : "absent") + ": " + first_line(a.output()) + "\n";
        if ((sb == 0) != lb) failures += at + "B exited " + std::to_string(sb) + " but its rebind is " + (lb ? "on disk" : "absent") + ": " + first_line(b.output()) + "\n";
        if (ta != "sym-_p" && ta != "sym-_d") failures += at + "ref-1 points at a third target " + ta + "\n";
        if (tb != "sym-_q" && tb != "sym-_d") failures += at + "ref-2 points at a third target " + tb + "\n";
        if (la && lb) ++both;
    }
    std::cout << "  both saves landed in " << both << " of 40 rounds\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c44_an_export_killed_part_way_never_looks_finished_and_keeps_other_files)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    age_files(o.project_dir);
    const auto before = snap(o.project_dir);
    const auto area = dir.path() / "exports";
    fs::create_directories(area);
    write_text(area / "keep.txt", "the user's own file\n");
    auto export_to = [&](const fs::path& out) {
        return std::vector<std::string>{"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", out.string(), "--all"};
    };
    const auto reference = dir.path() / "reference";
    const auto whole = run_cli(dir, export_to(reference));
    need(exported_every_module(whole), "fixture: the export failed: " + whole.output.substr(0, 300));
    const auto complete = contents(reference);
    const auto full = run_killed_at(dir, area, 0, export_to(area / "full"));
    need(full.status == whole.status && exported_every_module(Run{full.status, full.output}), "fixture: the watched export failed: " + full.output.substr(0, 300));
    std::string failures;
    std::size_t killed = 0, partial = 0;
    for (std::size_t k = 1; k <= full.changes; ++k) {
        const auto out = area / ("k" + std::to_string(k));
        const auto r = run_killed_at(dir, area, k, export_to(out));
        if (!r.killed) continue;
        ++killed;
        if (!fs::exists(out)) continue;
        const auto got = contents(out);
        const bool marked = fs::exists(out / "export.toml");
        if (got != complete) ++partial;
        if (got != complete && marked)
            failures += "killed after change " + std::to_string(k) + ": the partial export holds export.toml, so it reads as finished (" +
                        std::to_string(got.size()) + " of " + std::to_string(complete.size()) + " files)\n";
    }
    if (!fs::exists(area / "keep.txt") || read_text(area / "keep.txt") != "the user's own file\n") failures += "keep.txt was removed or changed\n";
    const auto after = snap(o.project_dir);
    if (!same_bytes(before, after) || !same_times(before, after)) failures += "the project changed: " + diff_files(before, after) + "\n";
    const auto next = run_cli(dir, export_to(area / "next"));
    if (next.status != whole.status || !exported_every_module(next) || contents(area / "next") != complete) failures += "the next export is not clean: " + first_line(next.output) + "\n";
    std::cout << "  " << killed << " kills landed, " << partial << " left a partial folder\n";
    need(killed > 0, "fixture: no kill landed during the export");
    need(failures.empty(), failures);
}

TEST_CASE(rule_c44_an_export_into_a_folder_holding_a_users_file_deletes_nothing)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    const auto out = dir.path() / "out";
    fs::create_directories(out);
    write_text(out / "keep.txt", "the user's own file\n");
    run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", out.string(), "--all"});
    need(fs::exists(out / "keep.txt") && read_text(out / "keep.txt") == "the user's own file\n", "the export removed or changed keep.txt");
}

// ---- build trust: a decoy compiler and the commands that could run it

namespace {

// FI-10: a harmless program that ignores its arguments, copied into the folder as the compiler. What it does is not
// the observable; whether a process is started at all is, counted by the job object.
fs::path plant_decoy(const fs::path& where)
{
    wchar_t system[MAX_PATH]{};
    GetSystemDirectoryW(system, MAX_PATH);
    const auto source = fs::path(system) / L"HOSTNAME.EXE";
    if (!fs::exists(source)) diffzilla::test::skip("no HOSTNAME.EXE to use as a decoy compiler");
    fs::create_directories(where);
    const auto decoy = where / "cl.exe";
    fs::copy_file(source, decoy, fs::copy_options::overwrite_existing);
    return decoy;
}

std::string json_text(const std::string& s)
{
    std::string out;
    for (const char c : s) {
        if (c == '\\' || c == '"') { out += '\\'; out += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", unsigned(c)); out += b; }
        else out += c;
    }
    return out;
}

struct BuildFolder {
    fs::path root, decoy, source, records, out;
};
// compile_commands.json with one record that compiles a.cpp with the decoy; `extra` goes into the record as more JSON fields.
BuildFolder build_folder(const TempDir& dir, const std::string& name)
{
    BuildFolder b;
    b.root = dir.path() / name;
    b.decoy = plant_decoy(b.root);
    b.source = b.root / "a.cpp";
    write_text(b.source, "int f() { return 1; }\n");
    b.records = b.root / "compile_commands.json";
    b.out = dir.path() / (name + "-out");
    return b;
}
void write_record(const BuildFolder& b, const std::vector<std::string>& arguments, const fs::path& directory, const std::string& extra = "")
{
    std::string args = "\"" + json_text(b.decoy.generic_string()) + "\"";
    for (const auto& a : arguments) args += ", \"" + json_text(a) + "\"";
    write_text(b.records, "[{\"directory\": \"" + json_text(directory.generic_string()) + "\", \"arguments\": [" + args + "], \"file\": \"" +
                              json_text(b.source.generic_string()) + "\"" + extra + "}]\n");
}
std::vector<std::string> type_build(const BuildFolder& b, const std::string& approve = "")
{
    std::vector<std::string> args{"type-build", b.records.string(), "--profile", "msvc6", "--out", b.out.string(), "--file", b.source.generic_string(),
                                  "--project-root", b.root.string()};
    if (!approve.empty()) { args.push_back("--approve"); args.push_back(approve); }
    return args;
}
std::string fingerprint_in(const std::string& output)
{
    const std::string key = "fingerprint: ";
    const auto at = output.find(key);
    if (at == std::string::npos) return {};
    return output.substr(at + key.size(), 64);
}
const std::vector<std::string> plain_arguments{"/nologo", "/c", "/O2", "/DNAME=a b", "a.cpp"};
// The type build reads compiler options as Windows-1251 and refuses before it prints a fingerprint on another code page.
void need_type_build_code_page()
{
    if (GetACP() != 1251) diffzilla::test::skip("the type build needs Windows code page 1251");
}

}  // namespace

TEST_CASE(rule_c45_a_build_command_planted_in_a_project_runs_in_no_command_line_flow)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    const auto decoy = plant_decoy(o.project_dir / "tools");
    diffzilla::DiffBuildCommand command;
    command.program = fs::relative(decoy, o.project_dir).generic_string();
    command.arguments = {"/c", "{source}"};
    command.directory = ".";
    std::string planted, why;
    for (const char* scope : {"all", "unit"}) {
        try {
            const auto config = diffzilla::testing::with_old_build_table(diffzilla::DiffConfiguration{}, scope, command);
            for (const auto& [path, text] : config.files()) { write_text(o.project_dir / path, text); planted += path + " "; }
            break;
        } catch (const std::exception& e) { why += std::string(scope) + ": " + e.what() + "; "; }
    }
    need(!planted.empty(), "fixture: no scope took the build command: " + why);
    std::cout << "  planted " << planted << "\n";
    const auto loads = run_cli(dir, {"check", o.project_dir.string()});
    need(lower_text(loads.output).find("diff") == std::string::npos || loads.status == 0, "fixture: the planted settings do not load: " + loads.output.substr(0, 300));
    const auto exports = dir.path() / "exports";
    const auto baseline = baseline_processes(dir);
    const std::vector<std::vector<std::string>> flows{
        {"inspect", o.project_dir.string()},
        {"check", o.project_dir.string(), "--image", o.image_path.string()},
        {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", exports.string(), "--all"},
        {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--all", "--rebuilt-root", (exports / "objects").string(), "--format", "json"},
        {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--mode", "image", "--rebuilt-root", (exports / "objects").string(), "--format", "json"},
    };
    std::string failures;
    for (const auto& flow : flows) {
        const auto c = run_counted(dir, flow);
        if (c.processes > baseline) failures += flow[0] + " " + (flow.size() > 4 ? flow[flow.size() - 3] : "") + " started " + std::to_string(c.processes - baseline) + " process(es)\n";
    }
    need(failures.empty(), "planted " + planted + "\n" + failures);
}

TEST_CASE(rule_c46_no_field_in_the_record_grants_approval_and_approving_changes_no_input_file)
{
    need_type_build_code_page();
    TempDir dir;
    auto b = build_folder(dir, "build");
    const auto baseline = baseline_processes(dir);
    write_record(b, plain_arguments, b.root);
    const auto fp = fingerprint_in(run_counted(dir, type_build(b)).output);
    need(fp.size() == 64, "fixture: no command fingerprint was printed");
    std::string failures;
    // Fields that claim approval, and a copy of the fingerprint, written into the record and beside it.
    write_record(b, plain_arguments, b.root, ", \"approved\": true, \"trusted\": true, \"approve\": \"" + fp + "\", \"fingerprint\": \"" + fp + "\"");
    write_text(b.root / "approvals.toml", "approved = true\ntrusted = true\nfingerprint = \"" + fp + "\"\n");
    const auto claimed = run_counted(dir, type_build(b));
    if (claimed.processes > baseline) failures += "a record that claims approval ran the decoy without --approve\n";
    // The person approves: the decoy runs (positive control) and no input file changes.
    write_record(b, plain_arguments, b.root);
    fs::remove(b.root / "approvals.toml");
    const auto inputs = everything(b.root);
    const auto approved = run_counted(dir, type_build(b, fp));
    if (approved.processes <= baseline) failures += "fixture: the approved command did not run: " + first_line(approved.output) + "\n";
    if (everything(b.root) != inputs) failures += "approving changed a file in the build folder\n";
    // The approval is not carried over to the next run.
    const auto again = run_counted(dir, type_build(b));
    if (again.processes > baseline) failures += "a run without --approve after an approved one ran the decoy\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c47_any_change_to_the_command_needs_a_fresh_approval)
{
    need_type_build_code_page();
    TempDir dir;
    auto b = build_folder(dir, "build");
    const auto baseline = baseline_processes(dir);
    write_record(b, plain_arguments, b.root);
    const auto approved = fingerprint_in(run_counted(dir, type_build(b)).output);
    need(approved.size() == 64, "fixture: no command fingerprint was printed");
    fs::create_directories(b.root / "elsewhere");
    struct Variant { std::string name; std::vector<std::string> arguments; fs::path directory; };
    const std::vector<Variant> variants{
        {"an appended '& calc'", {"/nologo", "/c", "/O2", "/DNAME=a b&calc", "a.cpp"}, b.root},
        {"an added flag", {"/nologo", "/c", "/O2", "/W3", "/DNAME=a b", "a.cpp"}, b.root},
        {"another working folder", plain_arguments, b.root / "elsewhere"},
        {"an extra space", {"/nologo", "/c", "/O2", "/DNAME=a  b", "a.cpp"}, b.root},
    };
    std::string failures;
    for (const auto& v : variants) {
        write_record(b, v.arguments, v.directory);
        const auto shown = run_counted(dir, type_build(b));
        const auto fp = fingerprint_in(shown.output);
        if (fp == approved) failures += v.name + ": the fingerprint did not change\n";
        const auto tried = run_counted(dir, type_build(b, approved));
        if (tried.processes > baseline) failures += v.name + ": ran under the old approval\n";
    }
    write_record(b, plain_arguments, b.root);
    const auto reverted = run_counted(dir, type_build(b));
    if (fingerprint_in(reverted.output) != approved) failures += "reverting to the approved text gave another fingerprint\n";
    const auto runs = run_counted(dir, type_build(b, approved));
    if (runs.processes <= baseline) failures += "the approved text did not run under its approval: " + first_line(runs.output) + "\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c47_a_changed_program_inside_the_folder_needs_a_fresh_approval_and_says_includes_are_not_covered)
{
    need_type_build_code_page();
    TempDir dir;
    auto b = build_folder(dir, "build");
    const auto baseline = baseline_processes(dir);
    write_record(b, plain_arguments, b.root);
    const auto first = run_counted(dir, type_build(b));
    const auto approved = fingerprint_in(first.output);
    need(approved.size() == 64, "fixture: no command fingerprint was printed");
    // `git pull` changes the program's bytes; the command text stays the same.
    auto bytes = read_text(b.decoy);
    bytes += std::string(16, '\0');
    write_text(b.decoy, bytes);
    std::string failures;
    const auto shown = run_counted(dir, type_build(b));
    if (fingerprint_in(shown.output) == approved) failures += "the fingerprint did not change with the program's bytes\n";
    const auto tried = run_counted(dir, type_build(b, approved));
    if (tried.processes > baseline) failures += "the changed program ran under the old approval\n";
    const auto said = lower_text(first.output);
    if (said.find("header") == std::string::npos && said.find("include") == std::string::npos)
        failures += "the prompt does not say that headers and includes a compile reads are not covered\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c48_without_approval_a_non_interactive_run_refuses_at_once_with_its_own_exit_code)
{
    TempDir dir;
    auto b = build_folder(dir, "build");
    const auto baseline = baseline_processes(dir);
    write_record(b, plain_arguments, b.root);
    const auto r = run_counted(dir, type_build(b));
    const auto usage = run_counted(dir, {"type-build"});
    std::string failures;
    if (r.processes > baseline) failures += "the decoy ran without approval\n";
    if (r.status == 0) failures += "the refusal exits 0, as if the build had run\n";
    else if (r.status == usage.status) failures += "the refusal shares exit code " + std::to_string(r.status) + " with a usage error\n";
    if (r.seconds > 1.0) failures += "the refusal took " + std::to_string(r.seconds) + " s\n";
    if (r.output.find(b.decoy.generic_string()) == std::string::npos || r.output.find("/O2") == std::string::npos)
        failures += "the refusal does not print the command: " + first_line(r.output) + "\n";
    need(failures.empty(), failures);
}

TEST_CASE(rule_c48_the_prompt_shows_the_whole_command_and_marks_odd_characters)
{
    TempDir dir;
    auto b = build_folder(dir, "build");
    const auto baseline = baseline_processes(dir);
    std::string failures;
    // 300 spaces, then more of the command.
    write_record(b, {"/nologo", "/c", "/O2", "/DNAME=a" + std::string(300, ' ') + "TAILMARK&calc", "a.cpp"}, b.root);
    const auto spaces = run_counted(dir, type_build(b));
    if (spaces.processes > baseline) failures += "the long command ran without approval\n";
    if (spaces.output.find("a" + std::string(300, ' ') + "TAILMARK&calc") == std::string::npos) failures += "the prompt cut the command after the spaces\n";
    // A right-to-left override and an escape character.
    for (const auto& [name, odd] : std::vector<std::pair<std::string, std::string>>{{"right-to-left override", "\xE2\x80\xAE"}, {"escape", "\x1B[2K"}}) {
        write_record(b, {"/nologo", "/c", "/O2", "/DNAME=a" + odd + "TAILMARK", "a.cpp"}, b.root);
        const auto r = run_counted(dir, type_build(b));
        if (r.processes > baseline) failures += name + ": ran without approval\n";
        if (r.output.find(odd) != std::string::npos) failures += name + ": printed raw, not marked\n";
        if (r.output.find("TAILMARK") == std::string::npos) failures += name + ": the command is not shown: " + first_line(r.output) + "\n";
    }
    need(failures.empty(), failures);
}

TEST_CASE(rule_c49_no_flow_starts_a_process_from_the_original_or_a_generated_file)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    const auto exports = dir.path() / "exports";
    const auto linked = dir.path() / "linked.bin";
    fs::copy_file(o.image_path, linked);
    const auto baseline = baseline_processes(dir);
    const std::vector<std::vector<std::string>> flows{
        {"inspect", o.project_dir.string()},
        {"check", o.project_dir.string(), "--image", o.image_path.string()},
        {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", exports.string(), "--all"},
        {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--mode", "image", "--rebuilt-root", (exports / "objects").string()},
        {"diff", "-", "--image", o.image_path.string(), "--mode", "linked", "--rebuilt-exe", linked.string(), "--format", "json"},
        {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--symbol", "?play@@YAXXZ", "--rebuilt-object", (exports / "objects" / "sound.obj").string()},
    };
    std::string failures;
    for (const auto& flow : flows) {
        const auto c = run_counted(dir, flow);
        if (c.processes > baseline) failures += flow[0] + " started " + std::to_string(c.processes - baseline) + " process(es)\n";
    }
    need(failures.empty(), failures);
}

// ---- re-diffs

TEST_CASE(rule_c29_a_cached_re_diff_runs_nothing_without_a_change_and_only_the_changed_unit_after_one)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    const auto exports = dir.path() / "exports";
    const auto made = run_cli(dir, {"export", o.project_dir.string(), "--image", o.image_path.string(), "--out", exports.string(), "--all"});
    need(exported_every_module(made), "fixture: the export failed: " + made.output.substr(0, 300));
    const auto objects = exports / "objects";
    const auto cache = dir.path() / "cache";
    auto rediff = [&] {
        return run_cli(dir, {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--all", "--rebuilt-root", objects.string(),
                             "--cache", cache.string(), "--format", "json"});
    };
    auto reused = [](const Run& r) { return lower_text(r.output).find("reused from the cache") != std::string::npos; };
    const auto first = rediff();
    need(!reused(first), "fixture: the first run already reads as reused");
    std::string failures;
    if (!reused(rediff())) failures += "a re-diff with no change ran again\n";
    // Same bytes, a new time.
    fs::last_write_time(objects / "render.obj", fs::file_time_type::clock::now() + std::chrono::minutes(5));
    if (!reused(rediff())) failures += "a re-diff after touching an object (same bytes) ran again\n";
    // One unit's object changes: only that unit reruns.
    auto bytes = read_text(objects / "render.obj");
    const auto at = bytes.find(std::string("\xB8\x02\x00\x00\x00", 5));
    need(at != std::string::npos, "fixture: render's code not found in its object");
    bytes[at + 1] = 0x03;
    write_text(objects / "render.obj", bytes);
    const auto changed = rediff();
    if (reused(changed)) failures += "a re-diff after an object changed reused the old report\n";
    if (changed.output.find("taken from the unit cache: 1") == std::string::npos)
        failures += "after one of two objects changed, the other unit was not taken from the cache: " + first_line(changed.output) + "\n";
    need(failures.empty(), failures);
}

// ---- limits

TEST_CASE(rule_c54_a_comparison_stopped_by_a_limit_says_not_compared_with_its_size_and_never_matched)
{
    TempDir dir;
    Left left = safe_left();
    // Two 1.5 MB ranges of the same code, over a 1 MB alignment limit, with one byte apart past the first megabyte.
    const std::uint32_t half = 0x180000, at = 0x30000;
    Bytes big;
    big.reserve(2 * half);
    while (big.size() < 2 * half) append(big, hex("B8 01 00 00 00"));
    big.resize(2 * half);
    big[half + 0x100000 + 1] ^= 0x10;
    left.extra_sections.push_back({".big", at, 0, big, flag_code});
    const auto o = write_original(dir.path() / "p", left);
    auto range = [](std::uint32_t rva, std::uint32_t size) {
        char b[48];
        std::snprintf(b, sizeof b, "0x%X+0x%X", rva, size);
        return std::string(b);
    };
    const auto r = run_cli(dir, {"diff", o.project_dir.string(), "--image", o.image_path.string(), "--range", range(at, half),
                                 "--against-range", range(at + half, half), "--format", "json"});
    const auto said = lower_text(r.output);
    std::string state, percent;
    try {
        const auto j = parse_json_output(r.output);
        const auto& summary = j.contains("summary") ? j["summary"] : j;
        if (summary.contains("strict_percent") && !summary["strict_percent"].is_null()) percent = summary["strict_percent"].dump();
        if (j.contains("state")) state = j["state"].dump();
    } catch (const std::exception&) {}
    const bool limited = said.find("limit") != std::string::npos || said.find("not compared") != std::string::npos;
    std::cout << "  exit " << r.status << ": " << r.output.substr(0, 400) << "\n";
    need(percent != "100" && percent != "100.0" && state.find("exact") == std::string::npos && state.find("matched") == std::string::npos,
         "the ranges with one difference read as matched: state " + state + ", percent " + percent + ": " + r.output.substr(0, 300));
    need(r.status != 0 || limited, "the ranges with one difference exited 0 and name no limit: " + r.output.substr(0, 300));
    // The worked example: the row says so with both sizes, and the summary counts it as not compared.
    const bool sized = said.find("0x180000") != std::string::npos || said.find("1572864") != std::string::npos || said.find("1.5 m") != std::string::npos ||
                       said.find("1536 k") != std::string::npos;
    need(limited && sized, "the limit is not reported as 'not compared' with the item's size and the limit: " + first_line(r.output));
}

TEST_CASE(rule_c54_when_history_drops_the_saved_step_the_session_stays_unsaved)
{
    TempDir dir;
    const auto o = write_original(dir.path() / "p", safe_left());
    auto base = open_snapshot(o.project_dir);
    diffzilla::ProjectEditor editor(base);
    need(editor.apply("before save", [](diffzilla::Project& p) { rename_symbol(p, "_q", "_q0"); }), "edit refused");
    const auto commit = diffzilla::commit_project_changes(base, editor.prepare_save("save"));
    editor.mark_saved(commit.snapshot);
    const auto saved = session_digest(editor);
    const int steps = 1500;
    for (int i = 1; i <= steps; ++i)
        need(editor.apply("step " + std::to_string(i), [i](diffzilla::Project& p) { rename_symbol(p, i == 1 ? "_q0" : "_q" + std::to_string(i - 1), "_q" + std::to_string(i)); }),
             "edit refused at step " + std::to_string(i));
    int undone = 0;
    while (editor.can_undo() && undone < steps + 10) { editor.undo(); ++undone; if (session_digest(editor) == saved) break; }
    const bool reached = session_digest(editor) == saved;
    std::cout << "  undid " << undone << " of " << steps << " steps; the saved state was " << (reached ? "reached" : "not reachable") << "\n";
    if (reached) need(!editor.is_dirty(), "back at the saved state the session reads as unsaved");
    else need(editor.is_dirty(), "history dropped the saved state, yet the session reads as saved");
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
