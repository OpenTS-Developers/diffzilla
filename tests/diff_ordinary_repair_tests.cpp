#include "../src/diff_ordinary_repair.hpp"
#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stop_token>
#include <tuple>
#include "test_case.hpp"
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F f, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(message) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(message));
}
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream file(path, std::ios::binary);
    file.exceptions(std::ios::badbit | std::ios::failbit);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back(
            {"sources.csv",
             metadata_schema(MetadataKind::Source).header,
             {{"review-source", "Synthetic ordinary authoring", sha256("ordinary authoring"), "16"}}});
    else
        source->rows.push_back({"review-source", "Synthetic ordinary authoring", sha256("ordinary authoring"), "16"});
    p.extra_tables.push_back({"evidence/ordinary-author.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, bool folded)
{
    p.extra_tables.back().rows.push_back(
        {"decl", "weak-external-v1", folded ? "target-a" : "external", "review-source", "1",
         folded
             ? R"({"version":1,"unit_kind":"unit","unit":"unit-a","name":"_Weak","fallback_kind":"member","search":2})"
             : R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"});
}
void projection(Project& p, std::string id, std::string context, std::string source, bool folded)
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", folded ? "call" : "field", "review-source", "2",
                                          "{\"version\":1,\"declaration\":\"decl\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
void same_canonical(const ProjectReadView& a, const ProjectReadView& b)
{
    need(a.references().size() == b.references().size(), "Canonical roster changed");
    const auto after_references = b.references();
    for (const auto& r : a.references()) {
        const auto at = std::ranges::find(after_references, r.id, &ProjectReference::id);
        need(at != after_references.end(), "Canonical field disappeared");
        const auto fields = [](const auto& ref) {
            return std::tie(ref.id, ref.contribution_id, ref.source, ref.kind, ref.target_id, ref.addend,
                            ref.observed_target, ref.state, ref.provenance, ref.file, ref.line,
                            ref.observed_absolute_value);
        };
        need(fields(r) == fields(*at), "Canonical intent/observations changed");
    }
    need(std::ranges::equal(a.fold_choices(), b.fold_choices()), "Folded choices changed");
}
d::OrdinaryRepairRequest canonical() { return {"unit", "field", FoldSourceContext::Canonical, {}}; }
void scalar(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture fixture(root, true);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    for (bool weak : {false, true}) {
        auto p = fixture.project;
        if (weak) {
            enable(p);
            declaration(p, false);
            projection(p, "projection", "canonical", "", false);
        }
        const std::string name = weak ? "replace" : "create";
        const auto path = root / (name + "-project");
        save_project_new(p, path);
        detail::RevisionEditor editor(load_project_snapshot(path));
        const auto before = editor.draft();
        const auto choices = d::ordinary_reference_scopes(before, "unit", "field");
        need(choices.choices.size() == 1 && choices.choices[0].context == FoldSourceContext::Canonical,
             "Implicit unit scope choices wrong");
        const auto review = d::prepare_ordinary_repair(before, image, canonical());
        const auto copy = review;
        const auto& s = review.summary();
        need(s.changed && s.adds_project_feature == !weak && bool(s.replaced_projection) == weak &&
                 bool(s.retained_declaration) == weak && s.original.target_id == "external" && s.file_offset == 0x201 &&
                 s.original_word == 0x402000 && s.intended_value == 0x2000 && !s.absolute && s.effects.size() == 1 &&
                 s.effects[0].after.ordinary_override == s.ordinary && s.effects[0].effective_decision_changes,
             "Ordinary review lost original facts or replacement effects");
        if (weak)
            need(s.replaced_projection->id == "projection" && s.replaced_projection->provenance == "review-source:2" &&
                     s.retained_declaration->id == "decl",
                 "Exact replaced weak facts lost");
        need(!editor.can_undo() && !editor.is_dirty(), "Preflight mutated editor");
        std::stop_source stop;
        stop.request_stop();
        NativeTaskControl cancelled{stop.get_token()};
        bool stopped = false;
        try {
            d::apply_ordinary_repair(editor, review, image, &cancelled);
        } catch (const TaskCancelled&) {
            stopped = true;
        }
        need(stopped && !editor.can_undo(), "Cancelled ordinary apply changed history");
        const auto different = std::make_shared<const PeImage>(parse_pe(testing::SyntheticPe{}.build()));
        refuses([&] { d::apply_ordinary_repair(editor, copy, different); }, "original image changed");
        need(!editor.can_undo(), "Changed image refusal changed history");
        need(d::apply_ordinary_repair(editor, copy, image), "Ordinary edit failed");
        need(editor.undo_labels().size() == 1 && editor.draft().required_features().at("weak-externals") == 1,
             "Ordinary edit not atomic");
        same_canonical(before, editor.draft());
        auto model = weak_externals(editor.draft());
        need(model.ordinary_overrides.size() == 1 && model.projections.empty() &&
                 model.declarations.size() == (weak ? 1u : 0u),
             "Ordinary edit deleted retained weak dependencies");
        Listing listing(editor.draft(), image.get());
        const auto input = d::project_symbol_input(editor.draft(), *image, listing, "entry");
        need(input.references.size() == 1 && input.references[0].native_ordinary_override == s.ordinary &&
                 !input.references[0].weak_target && input.references[0].target_name == "_External",
             "Live ordinary capture disagrees with reviewed intent");
        const auto noop = d::prepare_ordinary_repair(editor.draft(), image, canonical());
        need(!noop.summary().changed && noop.summary().existing_ordinary && noop.summary().ordinary == s.ordinary &&
                 !d::apply_ordinary_repair(editor, noop, image) && editor.undo_labels().size() == 1,
             "No-op ordinary review churned evidence");
        refuses([&] { d::apply_ordinary_repair(editor, review, image); }, "revision is stale");
        need(editor.undo() && !editor.is_dirty() && editor.draft().schema_version() == before.schema_version() &&
                 editor.redo(),
             "Ordinary upgrade not restored by one Undo/Redo");
        same_canonical(before, editor.draft());
        const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save ordinary decision"));
        editor.mark_saved(saved.snapshot);
        need(!editor.is_dirty() && editor.undo() && editor.redo() && !editor.is_dirty(),
             "Ordinary save adoption failed");
        need(!export_project(saved.snapshot, *image, root / (name + "-package")).blocked,
             "Ordinary package export failed");
        const auto exact = d::prepare_ordinary_repair(editor.draft(), image, canonical());
        std::stop_source final_stop;
        NativeTaskControl final;
        final.stop_token = final_stop.get_token();
        final.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "ordinary-repair-ready")
                final_stop.request_stop();
        };
        stopped = false;
        try {
            d::prepare_ordinary_repair(editor.draft(), image, canonical(), &final);
        } catch (const TaskCancelled&) {
            stopped = true;
        }
        need(stopped && !editor.is_dirty(), "Final review cancellation changed saved state");
    }
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), {}, canonical()); }, "verified original image");
    auto unknown = canonical();
    unknown.reference = "missing";
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), image, unknown); }, "missing mapping dependency");
    unknown = canonical();
    unknown.unit = "Unit";
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), image, unknown); }, "missing mapping dependency");
    unknown = canonical();
    unknown.source = "entry";
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), image, unknown); }, "Leave the source blank for a mapping field");
    unknown = canonical();
    unknown.context = FoldSourceContext::Member;
    unknown.source = "entry";
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), image, unknown); }, "requested scope");
    unknown = canonical();
    unknown.context = static_cast<FoldSourceContext>(99);
    refuses([&] { d::prepare_ordinary_repair(editor.draft(), image, unknown); }, "unknown source context");
    for (auto state : {ReferenceState::Rejected, ReferenceState::Unresolved}) {
        auto p = fixture.project;
        p.references[0].state = state;
        const auto path = root / (state == ReferenceState::Rejected ? "rejected" : "unresolved");
        save_project_new(p, path);
        refuses([&] { d::prepare_ordinary_repair(load_project_read_view(path), image, canonical()); },
                state == ReferenceState::Rejected ? "Restore relocation" : "convert-relocations");
    }
    auto literal = fixture.project;
    literal.symbols.back().name = "__real@3f800000";
    save_project_new(literal, root / "wrong-literal");
    refuses([&] { d::prepare_ordinary_repair(load_project_read_view(root / "wrong-literal"), image, canonical()); },
            "literal name does not match original stored bytes");
    auto named = fixture.project;
    named.symbols.back().name = "_UserFloat";
    save_project_new(named, root / "user-named");
    detail::RevisionEditor named_editor(load_project_snapshot(root / "user-named"));
    const auto named_review = d::prepare_ordinary_repair(named_editor.draft(), image, canonical());
    need(d::apply_ordinary_repair(named_editor, named_review, image) &&
             named_editor.draft().symbols()[1].name == "_UserFloat",
         "User-given float/data name was changed");
    auto collision = fixture.project;
    enable(collision);
    collision.symbols.back().name = "_Weak";
    auto fallback = collision.symbols.back();
    fallback.id = "fallback";
    fallback.name = "_Fallback";
    collision.symbols.push_back(fallback);
    declaration(collision, false);
    collision.extra_tables.back().rows.back()[2] = "fallback";
    projection(collision, "projection", "canonical", "", false);
    save_project_new(collision, root / "collision");
    refuses([&] { d::prepare_ordinary_repair(load_project_read_view(root / "collision"), image, canonical()); },
            "collides with a weak primary");
    auto duplicate = fixture.project;
    auto other = duplicate.references[0];
    other.id = "duplicate";
    duplicate.references.push_back(other);
    save_project_new(duplicate, root / "duplicate");
    refuses([&] { d::prepare_ordinary_repair(load_project_read_view(root / "duplicate"), image, canonical()); },
            "competing accepted");
    auto bytes = std::vector<std::byte>(image->bytes().begin(), image->bytes().end());
    testing::put32(bytes, 0x201, 0x402004);
    auto changed = std::make_shared<const PeImage>(parse_pe(bytes));
    auto inconsistent = fixture.project;
    inconsistent.image.sha256 = changed->sha256();
    save_project_new(inconsistent, root / "inconsistent");
    refuses([&] { d::prepare_ordinary_repair(load_project_read_view(root / "inconsistent"), changed, canonical()); },
            "decision in the mapping and observations disagree");
    bytes.assign(image->bytes().begin(), image->bytes().end());
    // Keep aligned raw storage and extend only the valid virtual tail. The
    // selected field has one backed byte and three unbacked bytes.
    testing::put32(bytes, testing::SyntheticPe::section_table + 8, 0x400);
    auto partial = std::make_shared<const PeImage>(parse_pe(bytes));
    need(partial->file_offset(Rva{0x11ff}, 1).has_value() && !partial->file_offset(Rva{0x11ff}, 4).has_value(),
         "Partial-backing fixture does not straddle the raw/virtual boundary");
    auto missing = fixture.project;
    missing.image.sha256 = partial->sha256();
    missing.contributions[0].rva = Rva{0x11fe};
    missing.symbols[0].rva = Rva{0x11fe};
    missing.references[0].source = Rva{0x11ff};
    const auto text_section =
        std::ranges::find(missing.sections, missing.contributions[0].section_id, &LogicalSection::id);
    need(text_section != missing.sections.end(), "Missing partial-backing logical section");
    text_section->end = 0x1400;
    save_project_new(missing, root / "partial");
    refuses([&] { d::prepare_ordinary_repair(load_project_read_view(root / "partial"), partial, canonical()); },
            "complete original backing");
    need(!editor.can_undo() && !editor.is_dirty(), "Refused review changed history");
}
void folded(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    for (const auto* variant : {"emission", "member", "protected", "disabled", "inherited-ordinary"}) {
        auto p = fixture.project;
        enable(p);
        declaration(p, true);
        projection(p, "default", "member", "caller-a", true);
        const std::string name = variant;
        if (name == "protected")
            projection(p, "override", "emission", "caller-a-copy", true);
        if (name == "disabled") {
            auto at = std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
            need(at != p.fold_emissions.end(), "Missing disabled fixture");
            at->enabled = false;
            at->required = false;
        }
        if (name == "inherited-ordinary") {
            p.required_features["weak-externals"] = 1;
            p.extra_tables.back().rows.pop_back();
            p.extra_tables.back().rows.push_back(
                {"ordinary-default", "weak-reference-v2", "call", "review-source", "3",
                 R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"member","source":"caller-a"})"});
        }
        testing::DiffRoutingFixture::reverify(p, *image);
        const auto path = root / (name + "-project");
        save_project_new(p, path);
        detail::RevisionEditor editor(load_project_snapshot(path));
        const auto before = editor.draft();
        auto choices = d::ordinary_reference_scopes(before, "unit-a", "call");
        need(choices.choices.size() == 3, "Folded scope choices missing canonical/member/emission");
        need(d::ordinary_reference_scopes(before, "unit-b", "call").choices.size() == 2,
             "Foreign canonical scope leaked");
        if (name == "disabled")
            need(!choices.choices.back().enabled, "Disabled scope lost");
        refuses([&] { d::prepare_ordinary_repair(before, image, {"unit", "call", FoldSourceContext::Canonical, {}}); },
                "Select an object by ID");
        const bool emission = name == "emission" || name == "inherited-ordinary";
        d::OrdinaryRepairRequest request{"unit-a", "call",
                                         emission ? FoldSourceContext::Emission : FoldSourceContext::Member,
                                         emission ? "caller-a-copy" : "caller-a"};
        const auto review = d::prepare_ordinary_repair(before, image, request);
        const auto& s = review.summary();
        need(s.effects.size() == (emission ? 1u : 2u) && bool(s.replaced_projection) == !emission,
             "Wrong scoped ordinary replacement");
        if (!emission)
            need(s.effects.front().future_default && s.effects.front().effective_decision_changes,
                 "Future ordinary default missing");
        const auto occurrence =
            std::ranges::find(s.effects, std::string("caller-a-copy"), &d::WeakDecisionEffect::source);
        need(occurrence != s.effects.end() && occurrence->active != (name == "disabled") &&
                 occurrence->effective_decision_changes != (name == "protected"),
             "Disabled/protected occurrence review wrong");
        if (name == "protected")
            need(occurrence->after.projection == "override", "Explicit weak occurrence was replaced by default edit");
        if (name == "inherited-ordinary")
            need(occurrence->before.ordinary_override == "ordinary-default" &&
                     occurrence->after.ordinary_override != occurrence->before.ordinary_override,
                 "Explicit ordinary confused with inheritance");
        need(d::apply_ordinary_repair(editor, review, image), "Scoped ordinary edit failed");
        same_canonical(before, editor.draft());
        const auto model = weak_externals(editor.draft());
        need(model.declarations.size() == 1 &&
                 model.ordinary_overrides.size() == (name == "inherited-ordinary" ? 2u : 1u),
             "Scoped ordinary edit deleted unrelated decisions");
        if (name == "emission")
            need(model.projections.size() == 1 && model.projections[0].id == "default",
                 "Weak default was expanded/removed");
        if (name == "protected")
            need(model.projections.size() == 1 && model.projections[0].id == "override", "Protected override removed");
        need(editor.undo() && !editor.is_dirty() && editor.redo(), "Scoped edit did not undo atomically");
        const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save scoped ordinary decision"));
        editor.mark_saved(saved.snapshot);
        need(!export_project(saved.snapshot, *image, root / (name + "-package")).blocked,
             "Scoped ordinary export failed");
    }
    save_project_new(fixture.project, root / "branch-project");
    detail::RevisionEditor branch(load_project_snapshot(root / "branch-project"));
    const auto branch_before = branch.draft();
    const auto branch_review = d::prepare_ordinary_repair(
        branch_before, image, {"unit-a", "jump", FoldSourceContext::Emission, "branch-a-copy"});
    need(branch_review.summary().original.addend == 5 && branch_review.summary().original_word == 0 &&
             branch_review.summary().intended_value == 0x1045,
         "Local branch arithmetic changed");
    need(d::apply_ordinary_repair(branch, branch_review, image), "Local branch ordinary edit failed");
    same_canonical(branch_before, branch.draft());
    Listing branch_listing(branch.draft(), image.get());
    const auto branch_input =
        d::project_symbol_input(branch.draft(), *image, branch_listing, "branch-a-copy", {}, nullptr, true, "unit-a");
    const auto local = std::ranges::find(branch_input.references, std::string("jump"), &d::Reference::native_id);
    need(local != branch_input.references.end() && local->local_target_offset == 5u &&
             local->native_ordinary_override == branch_review.summary().ordinary,
         "Local branch facts were erased by ordinary intent");
    const auto branch_saved =
        commit_project_changes(branch.base(), branch.prepare_save("Save local branch ordinary intent"));
    branch.mark_saved(branch_saved.snapshot);
    need(!export_project(branch_saved.snapshot, *image, root / "branch-package").blocked,
         "Local branch ordinary export failed");
    std::string unit = "unit-a", ref = "call";
    NativeTaskControl callback;
    callback.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "ordinary-scopes-captured") {
            unit.clear();
            ref.clear();
        }
    };
    const auto choices = d::ordinary_reference_scopes(load_project_read_view(fixture.root), unit, ref, &callback);
    need(unit.empty() && ref.empty() && choices.choices.size() == 3 && choices.choices.back().source == "caller-a-copy",
         "Scope capture borrowed caller strings across its callback");
}
void data_view(const fs::path& root)
{
    fs::create_directory(root);
    const auto image = std::make_shared<const PeImage>(testing::diff_data_view_image());
    const auto project = testing::diff_data_view_project(*image);
    write(root / "original.exe", image->bytes());
    save_project_new(project, root / "ordinary-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "ordinary-project"));
    const auto before = editor.draft();
    const auto review =
        d::prepare_ordinary_repair(before, image, {"owner-module", "inside", FoldSourceContext::Canonical, {}});
    need(review.summary().original_word == 0x402100 && review.summary().intended_value == 0x2100 &&
             review.summary().original.target_id == "owner",
         "Declared data owner field facts changed");
    need(d::apply_ordinary_repair(editor, review, image), "Data-view ordinary intent failed");
    same_canonical(before, editor.draft());
    need(!detail::ordinary_data_views(editor.draft().materialize(), image.get()).empty(),
         "Ordinary intent weakened the declared data-view proof");
    Listing listing(editor.draft(), image.get());
    const auto input = d::project_symbol_input(editor.draft(), *image, listing, "owner");
    const auto field = std::ranges::find(input.references, std::string("inside"), &d::Reference::native_id);
    need(field != input.references.end() && field->native_ordinary_override == review.summary().ordinary &&
             !field->weak_target,
         "Declared data-view capture lost ordinary intent");
    need(editor.undo() && !editor.is_dirty() && editor.redo(), "Data-view ordinary edit was not reversible");
    const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save ordinary data-view intent"));
    editor.mark_saved(saved.snapshot);
    const auto result = export_project(saved.snapshot, *image, root / "package");
    need(!result.blocked && result.exported == 2, "Ordinary data-view export failed");
}
void absolute_zero(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture fixture(root, true);
    const auto original = load_pe(fixture.image_path);
    std::vector<std::byte> bytes(original.bytes().begin(), original.bytes().end());
    const std::array<std::byte, 7> body{std::byte{0x64}, std::byte{0xa1}, std::byte{0},   std::byte{0},
                                        std::byte{0},    std::byte{0},    std::byte{0xc3}};
    std::copy(body.begin(), body.end(), bytes.begin() + 0x200);
    const auto image = std::make_shared<const PeImage>(parse_pe(bytes));
    write(fixture.image_path, bytes);
    auto p = fixture.project;
    p.schema_version = 3;
    p.required_features["absolute-references"] = 1;
    p.image.sha256 = image->sha256();
    p.contributions.front().size = 7;
    p.symbols.front().size = 7;
    p.symbols.back().rva.reset();
    p.symbols.back().absolute_value = 0;
    p.symbols.back().name = "__except_list";
    p.references.front().source = Rva{0x1002};
    p.references.front().observed_target.reset();
    p.references.front().observed_absolute_value = 0;
    save_project_new(p, root / "ordinary-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "ordinary-project"));
    const auto before = editor.draft();
    const auto review = d::prepare_ordinary_repair(before, image, canonical());
    need(review.summary().absolute && review.summary().original_word == 0 && review.summary().intended_value == 0 &&
             review.summary().file_offset == 0x202,
         "ABS zero was treated as missing/image-relative");
    need(d::apply_ordinary_repair(editor, review, image), "ABS-zero ordinary edit failed");
    same_canonical(before, editor.draft());
    const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save SEH ordinary intent"));
    editor.mark_saved(saved.snapshot);
    need(!export_project(saved.snapshot, *image, root / "package").blocked, "ABS-zero ordinary export failed");
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    fs::path root;
    try {
        const bool retain = argc == 3 && std::string_view(argv[1]) == "--work-dir";
        root = retain ? fs::absolute(argv[2])
                      : fs::temp_directory_path() /
                            ("diffzilla-ordinary-author-" +
                             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence root must be new");
        scalar(root / "scalar");
        folded(root / "folded");
        data_view(root / "data-view");
        absolute_zero(root / "absolute");
        if (!retain)
            fs::remove_all(root);
        std::cout << "Ordinary authoring: exact scopes, original field facts, preserved weak dependencies, history and "
                     "ABS zero passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\nEvidence: " << root << "\n";
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"scalar", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); scalar(root / "scalar"); }},
        {"folded", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); folded(root / "folded"); }},
        {"data_view", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); data_view(root / "data-view"); }},
        {"absolute_zero", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); absolute_zero(root / "absolute"); }},
    });
}
