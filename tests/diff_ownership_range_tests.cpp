#include "../src/diff_ownership_range.hpp"
#include "../src/revision_editor.hpp"
#include "diff_ownership_range_fixture.hpp"
#include "diffzilla/task.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template <class F> void refuses(F work, std::string_view text = {})
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const ValidationError& e) {
        need(text.empty() || std::string_view(e.what()).find(text) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected ownership review refusal");
}
template <class T> const T& get(const std::vector<T>& rows, std::string_view id)
{
    const auto at = std::ranges::find(rows, id, &T::id);
    need(at != rows.end(), "Missing record");
    return *at;
}
using Fixture = testing::OwnershipRangeFixture;

void core(const fs::path& directory)
{
    Fixture f(directory);
    const auto saved = load_project_snapshot(f.root);
    detail::RevisionEditor editor(saved);
    const auto source = editor.draft();
    const auto disk = saved.project().digest;
    auto review = d::prepare_ownership_range(source, f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    const auto& summary = review.summary();
    need(summary.parts.size() == 3 && summary.expressions.size() == 4, "Incomplete reviewed parts/expressions");
    need(summary.moved_symbols.size() == 2 && summary.moved_references == std::vector<StableId>{"from-middle"},
         "Wrong moved identities");
    need(summary.unknown_symbol_extents == 1, "Unknown data extent was treated as known");
    need(summary.parts[0].id == "group" && summary.parts[0].module_id == "source" && summary.parts[0].size == 8,
         "Prefix changed");
    need(summary.parts[1].module_id == "destination" && summary.parts[1].size == 8 && !summary.parts[1].alignment,
         "Middle geometry changed");
    need(summary.parts[2].module_id == "source" && summary.parts[2].size == 16, "Suffix changed");
    refuses([&] { d::apply_ownership_range(editor, review, f.image); }, "review every");
    need(!editor.is_dirty(), "Unacknowledged rebase edited draft");
    need(d::apply_ownership_range(editor, review, f.image, true), "Reviewed range was not applied");
    auto after = editor.draft().materialize();
    need(after.symbols.size() == 4 && after.references.size() == 7, "Records were lost or created");
    for (const auto& old : f.project.symbols) {
        const auto& now = get(after.symbols, old.id);
        need(now.name == old.name && now.rva == old.rva && now.binding == old.binding && now.size == old.size,
             "Symbol identity changed");
    }
    for (const auto& old : f.project.references) {
        const auto& now = get(after.references, old.id);
        need(now.source == old.source && now.kind == old.kind && now.state == old.state &&
                 now.observed_target == old.observed_target,
             "Reference decision/observation changed");
        if (old.state != ReferenceState::Accepted)
            need(now.target_id == old.target_id && now.addend == old.addend,
                 "Numeric/unresolved decision was rewritten");
        const auto a = project_symbol_rva(f.project, old.target_id), b = project_symbol_rva(after, now.target_id);
        need(a && b && std::int64_t(a->value) + old.addend == std::int64_t(b->value) + now.addend,
             "Original destination changed");
    }
    need(get(after.symbols, "b").contribution_id == summary.moved_owner &&
             get(after.symbols, "label").contribution_id == summary.moved_owner,
         "Moved symbols stayed behind");
    need(get(after.references, "from-middle").contribution_id == summary.moved_owner, "Source field stayed behind");
    need(load_project_snapshot(f.root).project().digest == disk, "Apply saved the project");
    need(editor.undo() && !editor.is_dirty() && editor.draft().contributions().size() == 2, "Undo was not one group");
    need(editor.redo() && editor.is_dirty(), "Redo failed");
    refuses([&] { d::apply_ownership_range(editor, review, f.image, true); }, "stale");
    need(editor.undo(), "Undo redo group failed");
    ModulePatch patch;
    patch.name = "Changed independently";
    std::vector<Operation> change{ModuleOperation{"source", EditMode::Update, patch}};
    editor.apply(change, "Unrelated edit", {}, f.image.get());
    refuses([&] { d::apply_ownership_range(editor, review, f.image, true); }, "stale");
    for (const auto request : std::vector<d::OwnershipRangeRequest>{{"a", "destination", Rva{0x1000}, 0x1008},
                                                                    {"c", "destination", Rva{0x1010}, 0x1020}}) {
        detail::RevisionEditor next(saved);
        const auto partial = d::prepare_ownership_range(next.draft(), f.image, request);
        need(partial.summary().parts.size() == 2, "Head/tail edit did not use one split");
        need(d::apply_ownership_range(next, partial, f.image, true) && next.undo() && !next.is_dirty(),
             "Head/tail atomic replay failed");
    }
}
void named_one_past(const fs::path& directory)
{
    Fixture f(directory, true);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto review = d::prepare_ownership_range(editor.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    const auto& summary = review.summary();
    need(summary.expressions.size() == 4 && summary.preserved_one_past.size() == 1,
         "One-past boundary was treated as a new target");
    need(summary.preserved_one_past.front().reference == "one-past", "Wrong named end expression");
    need(d::apply_ownership_range(editor, review, f.image, true), "One-past reviewed move failed");
    auto after = editor.draft().materialize();
    const auto& ref = get(after.references, "one-past");
    need(ref.target_id == "a" && ref.addend == 8 && ref.observed_target == std::optional<Rva>{Rva{0x1008}},
         "Named one-past mapping intent changed");
    need(editor.undo() && !editor.is_dirty(), "One-past move did not undo atomically");
}
void explicit_section_identity(const fs::path& directory)
{
    Fixture f(directory);
    auto project = f.project;
    project.sections.push_back({"overlapping-logical-section", "Alternative", Rva{0x1000}, 0x1020});
    const auto root = directory / "overlapping";
    save_project_new(project, root);
    detail::RevisionEditor editor(load_project_snapshot(root));
    const auto review = d::prepare_ownership_range(editor.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    for (const auto& part : review.summary().parts)
        need(part.section_id == review.summary().original.section_id, "Split inferred a different logical section");
    need(d::apply_ownership_range(editor, review, f.image, true) && editor.undo() && !editor.is_dirty(),
         "Explicit logical-section identity did not replay");
}
void proof_invalidation(const fs::path& directory)
{
    Fixture f(directory);
    auto project = f.project;
    project.schema_version = 2;
    project.extra_tables = {{"sources.csv",
                             {"id", "label", "sha256", "records"},
                             {{"proof-source", "Synthetic proof", f.image->sha256(), "1"}}},
                            {"evidence/idrange-00000000-100000000.csv",
                             {"id", "kind", "entity", "source", "record", "detail"},
                             {{"proof-evidence", "manual-correspondence", "fold", "proof-source", "1",
                               "Stale marker for ordinary invalidation"}}}};
    project.fold_groups = {{"fold", "a", "group", Rva{0x1000}, 6, "proof-evidence", {}, std::string(64, 'a')}};
    const auto path = directory / "proof";
    save_project_new(project, path);
    detail::RevisionEditor editor(load_project_snapshot(path));
    const auto review = d::prepare_ownership_range(editor.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010});
    need(review.summary().cleared_fold_seals == std::vector<StableId>{"fold"}, "Proof invalidation was hidden");
    need(d::apply_ownership_range(editor, review, f.image, true) &&
             editor.draft().fold_groups().front().verification_digest.empty(),
         "Native move preserved stale proof seal");
    need(editor.undo() && editor.draft().fold_groups().front().verification_digest == std::string(64, 'a'),
         "Undo did not restore prior proof state");
}
void refusals(const fs::path& directory)
{
    Fixture f(directory);
    auto saved = load_project_snapshot(f.root);
    detail::RevisionEditor editor(saved);
    for (const auto request : std::vector<d::OwnershipRangeRequest>{{"b", "destination", Rva{0x1008}, 0x100a},
                                                                    {"b", "destination", Rva{0x1004}, 0x1010},
                                                                    {"b", "destination", Rva{0x1009}, 0x1010},
                                                                    {"b", "source", Rva{0x1008}, 0x1010},
                                                                    {"b", "missing", Rva{0x1008}, 0x1010},
                                                                    {"b", "destination", Rva{0x1000}, 0x1020},
                                                                    {"b", "destination", Rva{0x1008}, 0x1030}})
        refuses([&] { (void)d::prepare_ownership_range(editor.draft(), f.image, request); });
    auto project = f.project;
    project.contributions[0].comdat = true;
    save_project_new(project, directory / "comdat");
    refuses(
        [&] {
            (void)d::prepare_ownership_range(load_project_read_view(directory / "comdat"), f.image,
                                             {"b", "destination", Rva{0x1008}, 0x1010});
        },
        "COMDAT");
    project = f.project;
    project.references.push_back({"crossing", "group", Rva{0x1007}, RelocationKind::Dir32, "a", 0, Rva{0x1000}});
    save_project_new(project, directory / "crossing");
    refuses(
        [&] {
            (void)d::prepare_ownership_range(load_project_read_view(directory / "crossing"), f.image,
                                             {"b", "destination", Rva{0x1008}, 0x1010});
        },
        "straddles");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    bool stopped = false;
    try {
        (void)d::prepare_ownership_range(editor.draft(), f.image, {"b", "destination", Rva{0x1008}, 0x1010},
                                         &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !editor.is_dirty(), "Cancelled review changed draft");
    auto mutable_image = std::make_shared<PeImage>(*f.image);
    std::shared_ptr<const PeImage> public_image = mutable_image;
    auto input = editor.draft();
    NativeTaskControl control;
    bool callback = false;
    control.progress = [&](const auto&) {
        callback = true;
        input = {};
        *mutable_image = parse_pe(testing::SyntheticPe{}.build());
    };
    const auto review =
        d::prepare_ownership_range(input, public_image, {"b", "destination", Rva{0x1008}, 0x1010}, &control);
    need(callback && review.summary().expressions.size() == 4, "Callback replaced owned review inputs");
    refuses([&] { d::apply_ownership_range(editor, review, public_image, true); }, "image");
    need(d::apply_ownership_range(editor, review, f.image, true), "Review with original image did not recover");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"core", [] { ::diffzilla::test::TempDir root; core(root.path() / "core"); }},
        {"named_one_past", [] { ::diffzilla::test::TempDir root; named_one_past(root.path() / "one-past"); }},
        {"explicit_section_identity", [] { ::diffzilla::test::TempDir root; explicit_section_identity(root.path() / "explicit-section"); }},
        {"proof_invalidation", [] { ::diffzilla::test::TempDir root; proof_invalidation(root.path() / "proof-invalidation"); }},
        {"refusals", [] { ::diffzilla::test::TempDir root; refusals(root.path() / "refusals"); }},
    });
}
