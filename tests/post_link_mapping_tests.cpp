#include "post_link_mapping_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "../src/revision_editor.hpp"
#include "../src/diff_project.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool rejected = false;
    try {
        action();
    } catch (const ValidationError&) {
        rejected = true;
    }
    need(rejected, "Invalid post-link mapping accepted");
}
void replace_detail(Project& p, std::string_view row, std::string_view a, std::string_view b)
{
    auto& value = testing::patch_row(p, row)[5];
    const auto at = value.find(a);
    need(at != value.npos, "Invalid test detail substitution");
    value.replace(at, a.size(), b);
}
void validation(const Project& good, const PeImage& image)
{
    const auto model = post_link_mapping(good);
    need(model.patches().size() == 2 && model.image_sha256() == image.sha256(), "Mapping identity/count changed");
    const auto captured = capture_post_link_patches(image, model.image_sha256(), model.patches());
    need(read_pre_link(image, captured, PostLinkLocation::Rva, 0x1001, 4).bytes == testing::patch_preimage(),
         "Native mapping did not restore the declared preimage");
    need(check_project(good, {}, &image).empty(), "Valid mapping acquired diagnostics");
    auto bad = good;
    bad.required_features.clear();
    refuses([&] { (void)post_link_mapping(bad); });
    refuses([&] { (void)check_project(bad); });
    bad = good;
    bad.schema_version = 2;
    refuses([&] { (void)post_link_mapping(bad); });
    bad = good;
    bad.required_features["post-link-patches"] = 2;
    refuses([&] { (void)check_project(bad); });
    const auto invalid = [&](auto mutate) {
        auto value = good;
        mutate(value);
        refuses([&] { (void)post_link_mapping(value); });
    };
    invalid([](auto& p) { testing::patch_row(p, "stamp")[1] = "post-link-patch-v2"; });
    invalid([](auto& p) { testing::patch_row(p, "preimage-high")[1] = "post-link-preimage-v2"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[2] = "entry"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[3].clear(); });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[3] = "missing-source"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[4] = "5"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[4] = "0"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[4] = "-1"; });
    invalid([](auto& p) { testing::patch_row(p, "stamp")[4] = "1.0"; });

    invalid([](auto& p) { testing::patch_row(p, "stamp")[0] = "anchor:bad"; });
    invalid([](auto& p) { testing::patch_row(p, "preimage-high")[0] = "preimage-low"; });
    invalid([](auto& p) { testing::patch_row(p, "preimage-high")[2] = "missing"; });
    invalid([](auto& p) { testing::patch_row(p, "preimage-high")[2] = "checksum"; });
    invalid([](auto& p) { replace_detail(p, "stamp", "4097", "-1"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "4097", "4097.0"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "4097", "18446744073709551616"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"size\":4", "\"size\":0"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"version\":1", "\"version\":true"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"version\":1", "\"version\":1,\"version\":1"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"version\":1", "\"version\":1,\"extra\":1"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"size\":4", "\"size\":{}"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"size\":4", "\"size\":[]"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "Reviewed synthetic stamp", std::string(513, 'a')); });
    invalid([](auto& p) { replace_detail(p, "stamp", sha256(testing::patch_preimage()), std::string(64, 'a')); });
    invalid([](auto& p) { replace_detail(p, "stamp", sha256(testing::patch_preimage()), "invalid"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "\"rva\"", "\"other\""); });
    invalid([](auto& p) { replace_detail(p, "stamp", "4097", "16384"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "\"offset\":2", "\"offset\":1"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "\"offset\":2", "\"offset\":3"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "0000", "00"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "0000", "0X"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "0000", ""); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "0000", "000"); });
    invalid([](auto& p) { replace_detail(p, "preimage-high", "0000", std::string(1026, '0')); });
    invalid([](auto& p) {
        auto& rows = testing::patch_evidence(p).rows;
        rows.erase(std::remove_if(rows.begin(), rows.end(), [](const auto& r) { return r[0] == "preimage-high"; }),
                   rows.end());
    });
    invalid([](auto& p) { testing::patch_evidence(p).header[0] = "wrong"; });
    invalid([](auto& p) {
        auto& r = testing::patch_row(p, "preimage-high");
        r.pop_back();
    });
    invalid([](auto& p) { replace_detail(p, "stamp", "Reviewed synthetic stamp", std::string("\xc0\x80", 2)); });
    invalid([](auto& p) { replace_detail(p, "stamp", "Reviewed synthetic stamp", R"(line\nbreak)"); });
    invalid([](auto& p) { replace_detail(p, "stamp", "Reviewed synthetic stamp", R"(\ufeff)"); });
    auto unicode = good;
    replace_detail(unicode, "stamp", "Reviewed synthetic stamp", R"(Unicode \u03b1 \u2192)");
    const auto unicode_model = post_link_mapping(unicode);
    need(unicode_model.patches()[0].note == "Unicode \xce\xb1 \xe2\x86\x92",
         "Escaped Unicode did not retain UTF-8 bytes");
    // Same-domain ranges cannot overlap, even when preimages are unknown.
    invalid([](auto& p) {
        replace_detail(p, "checksum", "\"file\"", "\"rva\"");
        replace_detail(p, "checksum", "216", "4097");
    });
    // Cross-domain aliases need actual file backing; metadata alone cannot prove it.
    bad = good;
    replace_detail(bad, "checksum", "216", "513");
    const auto diagnostics = check_project(bad, {}, &image);
    need(std::any_of(diagnostics.begin(), diagnostics.end(),
                     [](const auto& d) { return d.code == "post-link-patch-backing"; }),
         "Image-backed alias conflict was not reported");
    bad = good;
    replace_detail(bad, "checksum", "\"file\"", "\"rva\"");
    replace_detail(bad, "checksum", "216", "4608");
    const auto gap = check_project(bad, {}, &image);
    need(std::any_of(gap.begin(), gap.end(), [](const auto& d) { return d.code == "post-link-patch-backing"; }),
         "Uninitialized patch backing was not reported");
    auto limits = PostLinkMappingLimits{};
    limits.preimage_bytes = 3;
    refuses([&] { (void)post_link_mapping(good, limits); });
    limits = {};
    limits.patches = 1;
    refuses([&] { (void)post_link_mapping(good, limits); });
    limits = {};
    limits.blocks = 1;
    refuses([&] { (void)post_link_mapping(good, limits); });
    limits = {};
    limits.working_bytes = 65536;
    refuses([&] { (void)post_link_mapping(good, limits); });
    limits = {};
    limits.work = 1;
    refuses([&] { (void)post_link_mapping(good, limits); });
    auto changed = good;
    NativeTaskControl control;
    limits = {};
    bool observed = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        need(progress.phase == "post-link-mapping-owned", "Premature mapping observer");
        observed = true;
        changed = {};
        limits.work = 1;
        control = {};
    };
    const auto sealed = post_link_mapping(changed, limits, &control);
    need(observed && sealed.patches().size() == 2 && sealed.patches()[0].preimage == testing::patch_preimage(),
         "Observer replaced mapping inputs");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)post_link_mapping(good, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Mapping pre-cancel ignored");
    stop = {};
    control = {stop.get_token()};
    control.progress = [&](const NativeTaskProgress&) {
        stop.request_stop();
        control = {};
    };
    cancelled = false;
    try {
        (void)post_link_mapping(good, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Mapping captured stop token changed");
}
void workflow(const std::filesystem::path& root)
{
    testing::DiffFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    const auto before = load_project_snapshot(fixture.root);
    auto good = before.project();
    testing::add_post_link_fixture(good);
    validation(good, image);
    detail::RevisionEditor editor(before);
    need(editor.apply("Record reviewed post-link knowledge", [](auto& p) { testing::add_post_link_fixture(p); }),
         "Mapping edit was lost");
    auto changes = editor.prepare_save("Save post-link mapping");
    auto commit = commit_project_changes(before, changes);
    editor.mark_saved(commit.snapshot);
    const auto& after = commit.snapshot.project();
    save_project_new(after, root / "patch-project");
    const auto labels = editor.undo_labels();
    refuses([&] {
        (void)editor.apply("Invalid partial preimage edit",
                           [](auto& candidate) { replace_detail(candidate, "preimage-low", "0200", "0300"); });
    });
    const auto unchanged = post_link_mapping(editor.draft());
    const auto stamp = std::find_if(unchanged.patches().begin(), unchanged.patches().end(),
                                    [](const auto& patch) { return patch.id == "stamp"; });
    need(!editor.is_dirty() && editor.undo_labels() == labels && stamp != unchanged.patches().end() &&
             stamp->preimage == testing::patch_preimage(),
         "Invalid preimage edit changed history or draft bytes");

    need(after.mapping_digest != before.project().mapping_digest && after.digest != before.project().digest,
         "Post-link knowledge was excluded from mapping identity");
    auto view = load_project_read_view(fixture.root);
    const auto model = post_link_mapping(view);
    need(model.patches().size() == 2 && view.work_stats().legacy_materializations == 0,
         "Retained capture flattened the project");
    const auto captured = capture_post_link_patches(image, model.image_sha256(), model.patches());
    need(read_pre_link(image, captured, PostLinkLocation::Rva, 0x1001, 4).bytes == testing::patch_preimage(),
         "Saved preimage changed");
    Listing listing(view, &image);
    const auto input = diff::project_symbol_input(view, image, listing, "entry");
    need(input.bytes[1] == std::byte{1} &&
             std::any_of(input.diagnostics.begin(), input.diagnostics.end(),
                         [](const auto& s) { return s.find("raw executable bytes") != s.npos; }),
         "Raw diff lost unsupported-patch status or changed original bytes");
    const auto prepared = prepare_module_export(after, "unit", image);
    need(prepared.plan.sections().size() == 1, "Compiler export lost its code section");
    const auto& payload = std::get<InitializedData>(prepared.plan.sections().front().storage).bytes;
    need(payload.size() == 6 && payload[1] == std::byte{2}, "Export did not use compiler preimage bytes");
    const auto exported = export_module(commit.snapshot, image, "unit", root / "compiler-package");
    need(exported.exported == 1 && exported.blocked == 0, "Compiler package did not export");
    ProjectEditor stale(before);
    stale.apply("Stale metadata edit", [](auto& p) { p.name = "Stale"; });
    refuses([&] { (void)commit_project_changes(before, stale.prepare_save("Stale save")); });
    need(load_project_snapshot(fixture.root).project().digest == after.digest, "Stale save changed patch evidence");
    need(editor.undo(), "Mapping undo failed");
    auto undone = commit_project_changes(editor.base(), editor.prepare_save("Save post-link undo"));
    editor.mark_saved(undone.snapshot);
    need(!undone.snapshot.project().required_features.contains("post-link-patches") &&
             post_link_mapping(undone.snapshot.project()).patches().empty() &&
             undone.snapshot.project().schema_version == before.project().schema_version,
         "Mapping undo failed to restore original records and schema");
    need(editor.redo(), "Mapping redo failed");
    auto redone = commit_project_changes(editor.base(), editor.prepare_save("Save post-link redo"));
    editor.mark_saved(redone.snapshot);
    need(redone.snapshot.project().digest == after.digest, "Mapping redo changed canonical preimages");
    // Existing native recovery must replay the manifest feature and evidence atomically.
    const auto state = fixture.root / ".local" / "diffzilla";
    for (const auto& [path, bytes] : after.files.view()) {
        if (!path.starts_with("evidence/"))
            continue;
        const auto previous = undone.snapshot.project().files.view().find(path);
        if (previous == undone.snapshot.project().files.view().end())
            std::filesystem::remove(fixture.root / path);
        else {
            std::ofstream output(fixture.root / path, std::ios::binary | std::ios::trunc);
            output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(previous->second.data(), static_cast<std::streamsize>(previous->second.size()));
        }
    }
    std::filesystem::copy(state / "history" / redone.change_id, state / "pending",
                          std::filesystem::copy_options::recursive);
    std::stop_source stop;
    NativeTaskControl recovery{stop.get_token()};
    bool observed = false, cancelled = false;
    recovery.progress = [&](const NativeTaskProgress& p) {
        if (p.phase == "metadata-read") {
            // A read lays the pending save over the files and writes nothing; the next save finishes it.
            observed = std::filesystem::exists(state / "pending");
            stop.request_stop();
        }
    };
    try {
        (void)refresh_project_snapshot(before, nullptr, &recovery);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(observed && cancelled && load_project_snapshot(fixture.root).project().digest == after.digest,
         "A cancelled read wrote the pending save or did not read it");
    const auto reverse = reverse_project_changes(read_project_changes(redone.snapshot, commit.change_id));
    const auto reversed = commit_project_changes(redone.snapshot, reverse);
    need(reversed.snapshot.project().digest == before.project().digest, "Receipt reversal lost original mapping");
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
            try {
                const std::filesystem::path root(argv[2]);
                need(std::filesystem::create_directory(root), "Evidence directory must be new");
                workflow(root);
                return 0;
            } catch (const std::exception& error) {
                std::cerr << error.what() << '\n';
                return 1;
            }
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"workflow", [] { ::diffzilla::test::TempDir root; workflow(root.path()); }},
    });
}
