#include "../src/diff_project.hpp"
#include "../src/diff_weak_removal.hpp"
#include "../src/diff_weak_repair.hpp"
#include "../src/project_read_access.hpp"
#include "../src/revision_editor.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/weak.hpp"
#include <chrono>
#include <iostream>
#include <stop_token>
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
template <class F> void refuses(F f, std::string_view text)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        f();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(text) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(text));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (sources == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"review-source", "Synthetic removal controls", sha256("Removal controls"), "8"}}});
    else
        sources->rows.push_back({"review-source", "Synthetic removal controls", sha256("Removal controls"), "8"});
    p.extra_tables.push_back({"evidence/weak-removal.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string id = "decl", std::string unit = "unit", bool member = false)
{
    p.extra_tables.back().rows.push_back(
        {id, "weak-external-v1", member ? "target-a" : "external", "review-source", "1",
         "{\"version\":1,\"unit_kind\":\"" + std::string(member ? "unit" : "module") + "\",\"unit\":\"" + unit +
             "\",\"name\":\"_Weak\",\"fallback_kind\":\"" + (member ? "member" : "symbol") + "\",\"search\":2}"});
}
void projection(Project& p, std::string id = "projection", std::string declaration = "decl",
                std::string reference = "field", std::string context = "canonical", std::string source = "")
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", reference, "review-source", "2",
                                          "{\"version\":1,\"declaration\":\"" + declaration + "\",\"context\":\"" +
                                              context + "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
d::WeakRemovalRequest remove_projection(std::string id = "projection")
{
    return {d::WeakRemovalKind::Projection, std::move(id), false};
}
d::WeakRemovalRequest remove_declaration(bool cascade = false)
{
    return {d::WeakRemovalKind::Declaration, "decl", cascade};
}
template <class Rows> const auto& exact(const Rows& rows, std::string_view id)
{
    const auto at = std::ranges::find(rows, id, [](const auto& x) { return std::string_view(x.id); });
    need(at != rows.end(), "Missing exact fixture ID");
    return *at;
}
void check_canonical(const ProjectReadView& before, const ProjectReadView& after)
{
    need(before.references().size() == after.references().size(), "Reference roster changed");
    for (const auto& a : before.references()) {
        const auto& b = exact(after.references(), a.id);
        need(a.contribution_id == b.contribution_id && a.source == b.source && a.kind == b.kind &&
                 a.target_id == b.target_id && a.addend == b.addend && a.observed_target == b.observed_target &&
                 a.state == b.state && a.provenance == b.provenance && a.file == b.file && a.line == b.line &&
                 a.observed_absolute_value == b.observed_absolute_value,
             "Removal rewrote canonical intent/observations");
    }
}
void scalar(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto p = fixture.project;
    enable(p);
    declaration(p);
    projection(p);
    const auto project = root / "review-project";
    save_project_new(p, project);
    const auto snapshot = load_project_snapshot(project);
    detail::RevisionEditor editor(snapshot);
    const auto original = editor.draft();
    refuses([&] { d::prepare_weak_removal(editor.draft(), image, remove_declaration()); }, "still has projections");
    refuses([&] { d::prepare_weak_removal(editor.draft(), image, remove_projection("Entry")); }, "with that ID");
    refuses(
        [&] { d::prepare_weak_removal(editor.draft(), image, {d::WeakRemovalKind::Projection, "projection", true}); },
        "cascade applies only");
    refuses([&] { d::prepare_weak_removal(editor.draft(), nullptr, remove_projection()); }, "verified original image");
    need(!editor.is_dirty() && !editor.can_undo(), "Refused review changed history");
    const auto review = d::prepare_weak_removal(editor.draft(), image, remove_projection());
    const auto copy = review;
    need(review.summary().removed_projections == std::vector<StableId>{"projection"} &&
             review.summary().removed_declarations.empty() && review.summary().effects.size() == 1,
         "Projection removal roster is wrong");
    const auto& effect = review.summary().effects.front();
    need(effect.before.weak_name == "_Weak" && effect.before.projection == "projection" &&
             effect.after.projection.empty() && effect.original.target_id == "external" &&
             effect.original.addend == 0 && effect.active && !effect.future_default &&
             effect.effective_decision_changes,
         "Wrong before/after canonical effect");
    need(d::apply_weak_removal(editor, copy, image), "Projection removal failed");
    check_canonical(original, editor.draft());
    auto next = weak_externals(editor.draft());
    need(next.projections.empty() && next.declarations.size() == 1, "Unused declaration was automatically removed");
    need(editor.draft().required_features().at("weak-externals") == 1, "Feature gate was automatically downgraded");
    need(editor.undo_labels().size() == 1, "Removal was not one history group");
    Listing listing(editor.draft(), image.get());
    const auto input = d::project_symbol_input(editor.draft(), *image, listing, "entry");
    need(input.references.size() == 1 && !input.references[0].weak_target &&
             input.references[0].target_name == "_External",
         "Ordinary capture still uses removed weak expression");
    auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save projection removal"));
    editor.mark_saved(saved.snapshot);
    need(!editor.is_dirty(), "Save did not adopt reviewed state");
    need(export_module(saved.snapshot, *image, "unit", root / "projection-package").exported == 1,
         "Projection export failed");
    need(editor.undo() && weak_externals(editor.draft()).projections.size() == 1, "Undo lost original projection");
    check_canonical(original, editor.draft());
    need(editor.redo() && !editor.is_dirty(), "Redo differs from saved removal");
    const auto unused = d::prepare_weak_removal(editor.draft(), image, remove_declaration());
    need(unused.summary().effects.empty() && unused.summary().removed_projections.empty() &&
             unused.summary().removed_declarations == std::vector<StableId>{"decl"},
         "Unused declaration not explicit");
    need(unused.summary().removed_declaration_records.size() == 1 &&
             unused.summary().removed_declaration_records[0].name == "_Weak" &&
             unused.summary().removed_declaration_records[0].unit_id == "unit" &&
             !unused.summary().removed_declaration_records[0].provenance.empty(),
         "Unused declaration review lost its name, scope or provenance");
    need(d::apply_weak_removal(editor, unused, image), "Unused declaration removal failed");
    auto removed = commit_project_changes(editor.base(), editor.prepare_save("Save declaration removal"));
    editor.mark_saved(removed.snapshot);
    need(export_module(removed.snapshot, *image, "unit", root / "declaration-package").exported == 1,
         "Declaration export failed");
    need(weak_externals(editor.draft()).declarations.empty(), "Explicit declaration remained");
    bool source_kept = false;
    for (const auto& table : editor.draft().extra_tables())
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows)
                if (!row.empty() && row[0] == "review-source")
                    source_kept = true;
    need(source_kept, "Removal deleted source provenance");
    check_canonical(original, editor.draft());
    // Persist independent projection-only state separately, so verifiers can
    // reconstruct the unused weak declaration as well as the ordinary field.
    save_project_new(saved.snapshot.project(), root / "projection-project");

    detail::RevisionEditor cascade(snapshot);
    const auto together = d::prepare_weak_removal(cascade.draft(), image, remove_declaration(true));
    need(together.summary().removed_projections.size() == 1 && together.summary().removed_declarations.size() == 1,
         "Cascade roster omitted a dependent");
    need(d::apply_weak_removal(cascade, together, image) && cascade.undo_labels().size() == 1, "Cascade not atomic");
    check_canonical(original, cascade.draft());
    need(weak_externals(cascade.draft()).declarations.empty() && cascade.undo() &&
             weak_externals(cascade.draft()).projections.size() == 1,
         "Cascade undo lost dependencies");

    detail::RevisionEditor stale(snapshot);
    const auto old = d::prepare_weak_removal(stale.draft(), image, remove_projection());
    SymbolPatch patch;
    patch.display_name = "Changed during review";
    need(stale.apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, patch}}, "Stale control")
             .changed,
         "Stale control failed");
    refuses([&] { d::apply_weak_removal(stale, old, image); }, "revision is stale");
    need(weak_externals(stale.draft()).projections.size() == 1 && stale.undo_labels().size() == 1,
         "Stale apply partially removed records");
    detail::RevisionEditor pristine(snapshot);
    const auto unchanged = d::prepare_weak_removal(pristine.draft(), image, remove_projection());
    testing::SyntheticPe different;
    const auto other_image = std::make_shared<const PeImage>(parse_pe(different.build()));
    refuses([&] { d::apply_weak_removal(pristine, unchanged, other_image); }, "original image changed");
    need(!pristine.can_undo(), "Wrong image refusal changed history");
    // A correctly reviewed in-memory edit still obeys the full saved-project
    // identity when another writer has already published different metadata.
    detail::RevisionEditor old_writer(snapshot);
    const auto old_review = d::prepare_weak_removal(old_writer.draft(), image, remove_projection());
    need(d::apply_weak_removal(old_writer, old_review, image), "Stale writer fixture removal failed");
    const auto old_changes = old_writer.prepare_save("Stale save");
    refuses([&] { commit_project_changes(old_writer.base(), old_changes); }, "changed on disk");
    need(weak_externals(load_project_snapshot(project).project()).declarations.empty(),
         "Stale save changed published declaration removal");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        d::apply_weak_removal(pristine, unchanged, image, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !pristine.can_undo(), "Cancelled apply changed history");
    stopped = false;
    try {
        d::prepare_weak_removal(pristine.draft(), image, remove_projection(), &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !pristine.can_undo(), "Cancelled prepare changed history");
    NativeTaskControl last;
    std::stop_source final_stop;
    last.stop_token = final_stop.get_token();
    last.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "weak-removal-ready")
            final_stop.request_stop();
    };
    stopped = false;
    try {
        d::prepare_weak_removal(pristine.draft(), image, remove_projection(), &last);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !pristine.can_undo(), "Final callback cancellation published review");
}
std::string descriptor(const ProjectReadView& model, std::string_view id)
{
    for (const auto& table : model.extra_tables())
        for (const auto& row : table.rows)
            if (row.size() == 6 && row[0] == id)
                return row[5];
    throw std::runtime_error("Missing native proof descriptor");
}
void ordinary_view(const fs::path& root)
{
    fs::create_directories(root);
    const auto image = std::make_shared<const PeImage>(testing::diff_data_view_image());
    auto project = testing::diff_data_view_project(*image);
    save_project_new(project, root / "project");
    Section allocation{
        "value", ".rdata", Rva{0x2100}, 4, SectionKind::ReadOnlyData, InitializedData{image->read(Rva{0x2100}, 16)}};
    const auto object = d::parse_coff(
        emit_coff(
            ExportPlan({allocation},
                       {{"owner", "_owner", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"value", 0}, {}},
                        {"weak",
                         "_WeakOwner",
                         SymbolBinding::External,
                         SymbolKind::Data,
                         WeakUndefinedSymbol{"owner", 2},
                         {}}},
                       {{"inside", "value", 8, RelocationKind::Dir32, "weak", 0}}))
            .bytes);
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto owner = d::find_definition(object, "_owner");
    need(owner.has_value(), "Missing ordinary-view fixture definition");
    const auto repair = d::prepare_weak_repair(editor.draft(), image, object,
                                               {"owner", "owner-module", "inside", "owner", *owner, 8, {}});
    need(d::apply_weak_repair(editor, repair, image, object), "Cannot create proved weak data view control");
    const auto weak = editor.draft();
    const auto old = descriptor(weak, "view-proof");
    const auto review = d::prepare_weak_removal(weak, image, remove_projection(repair.summary().projection));
    need(std::ranges::find(review.summary().refreshed_proofs, std::string("view-proof")) !=
             review.summary().refreshed_proofs.end(),
         "Removal omitted affected data-view proof");
    need(d::apply_weak_removal(editor, review, image), "Ordinary-view removal failed");
    need(descriptor(editor.draft(), "view-proof") != old &&
             !detail::ordinary_data_views(editor.draft().materialize(), image.get()).empty(),
         "Removal retained stale ordinary-view dependency proof");
    check_canonical(weak, editor.draft());
    need(editor.undo() && descriptor(editor.draft(), "view-proof") == old,
         "Removal undo did not restore the exact prior data-view proof");
    need(editor.redo(), "Removal proof redo failed");
}
void folded(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto p = fixture.project;
    enable(p);
    declaration(p, "decl", "unit-a", true);
    projection(p, "default", "decl", "call", "member", "caller-a");
    projection(p, "override", "decl", "call", "emission", "caller-a-copy");
    testing::DiffRoutingFixture::reverify(p, *image);
    const auto project = root / "review-project";
    save_project_new(p, project);
    const auto snapshot = load_project_snapshot(project);
    detail::RevisionEditor editor(snapshot);
    const auto original = editor.draft();
    const auto reveal = d::prepare_weak_removal(editor.draft(), image, remove_projection("override"));
    need(reveal.summary().effects.size() == 1 && reveal.summary().effects[0].before.projection == "override" &&
             reveal.summary().effects[0].after.projection == "default" &&
             reveal.summary().effects[0].context == FoldSourceContext::Emission,
         "Removing emission override did not disclose inherited default");
    need(d::apply_weak_removal(editor, reveal, image), "Emission removal failed");
    Listing listing(editor.draft(), image.get());
    const auto input =
        d::project_symbol_input(editor.draft(), *image, listing, "caller-a-copy", {}, nullptr, true, "unit-a");
    need(!input.references.empty() && input.references[0].weak_target, "Inherited member default was suppressed");
    check_canonical(original, editor.draft());
    need(editor.undo(), "Cannot restore override");
    const auto member = d::prepare_weak_removal(editor.draft(), image, remove_projection("default"));
    need(member.summary().effects.size() == 2, "Member review omitted future/active contexts");
    const auto& future = member.summary().effects[0];
    need(future.future_default && future.effective_decision_changes && future.after.projection.empty(),
         "Future inheritance change missing");
    const auto active =
        std::ranges::find(member.summary().effects, std::string("caller-a-copy"), &d::WeakRemovalEffect::source);
    need(active != member.summary().effects.end() && active->active && !active->effective_decision_changes &&
             active->after.projection == "override",
         "Member removal changed an existing emission override");
    need(d::apply_weak_removal(editor, member, image), "Member removal failed");
    check_canonical(original, editor.draft());
    for (const auto& group : editor.draft().fold_groups())
        need(!group.verification_digest.empty() &&
                 group.verification_digest == fold_dependency_digest(editor.draft(), group.id),
             "Removal left stale fold seal");
    const auto remaining = weak_externals(editor.draft());
    need(remaining.projections.size() == 1 && remaining.projections.front().id == "override",
         "Removing member default expanded or deleted occurrence overrides");
    need(editor.undo() && !editor.is_dirty(), "Member removal did not undo atomically");
    const auto cascade = d::prepare_weak_removal(editor.draft(), image, remove_declaration(true));
    need(cascade.summary().removed_projections.size() == 2 && cascade.summary().effects.size() == 2,
         "Cascade deduplication lost contextual effects");
    need(d::apply_weak_removal(editor, cascade, image), "Folded cascade failed");
    check_canonical(original, editor.draft());
    auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save folded cascade"));
    editor.mark_saved(saved.snapshot);
    const auto exported = export_project(saved.snapshot, *image, root / "cascade-package");
    need(exported.exported == 2 && !exported.blocked, "Folded cascade cannot export");
    auto disabled_project = p;
    auto occurrence =
        std::ranges::find(disabled_project.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    need(occurrence != disabled_project.fold_emissions.end(), "Missing disabled occurrence fixture");
    occurrence->enabled = false;
    std::erase_if(disabled_project.extra_tables.back().rows, [](const auto& row) { return row[0] == "override"; });
    testing::DiffRoutingFixture::reverify(disabled_project, *image);
    save_project_new(disabled_project, root / "disabled-project");
    detail::RevisionEditor disabled_editor(load_project_snapshot(root / "disabled-project"));
    const auto disabled_review = d::prepare_weak_removal(disabled_editor.draft(), image, remove_projection("default"));
    const auto disabled = std::ranges::find(disabled_review.summary().effects, std::string("caller-a-copy"),
                                            &d::WeakRemovalEffect::source);
    need(disabled != disabled_review.summary().effects.end() && !disabled->active &&
             disabled->effective_decision_changes && disabled->after.projection.empty(),
         "Disabled occurrence missing from review");
    need(d::apply_weak_removal(disabled_editor, disabled_review, image), "Disabled default removal failed");
}

void ordinary(Project& p, std::string id, std::string reference, std::string context, std::string source,
              bool module = false)
{
    p.required_features["weak-externals"] = 1;
    p.extra_tables.back().rows.push_back({id, "weak-reference-v2", reference, "review-source", "3",
                                          "{\"version\":2,\"expression\":\"ordinary\",\"unit_kind\":\"" +
                                              std::string(module ? "module" : "unit") + "\",\"unit\":\"" +
                                              (module ? "unit" : "unit-a") + "\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\"}"});
}
d::WeakRemovalRequest remove_ordinary(std::string id = "ordinary")
{
    return {d::WeakRemovalKind::OrdinaryOverride, std::move(id), false};
}
void version_two(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto p = fixture.project;
    enable(p);
    declaration(p, "decl", "unit-a", true);
    projection(p, "default", "decl", "call", "member", "caller-a");
    ordinary(p, "ordinary", "call", "emission", "caller-a-copy");
    const auto save_variant = [&](Project project, std::string_view name) {
        testing::DiffRoutingFixture::reverify(project, *image);
        const auto directory = root / name;
        save_project_new(project, directory);
        return load_project_snapshot(directory);
    };
    const auto original = save_variant(p, "original-project");
    detail::RevisionEditor editor(original);
    const auto before = editor.draft();
    refuses([&] { d::prepare_weak_removal(before, image, remove_projection("ordinary")); }, "with that ID");
    refuses([&] { d::prepare_weak_removal(before, image, remove_ordinary("default")); }, "with that ID");
    refuses([&] { d::prepare_weak_removal(before, image, {d::WeakRemovalKind::OrdinaryOverride, "ordinary", true}); },
            "cascade applies only");
    need(!editor.can_undo(), "Refused v2 review changed history");
    const auto review = d::prepare_weak_removal(before, image, remove_ordinary());
    const auto copy = review;
    const auto& summary = review.summary();
    need(summary.removed_ordinary_overrides == std::vector<StableId>{"ordinary"} &&
             summary.removed_ordinary_records.size() == 1 &&
             summary.removed_ordinary_records[0].reference_id == "call" &&
             !summary.removed_ordinary_records[0].provenance.empty() && summary.removed_projections.empty() &&
             summary.removed_declarations.empty() && summary.effects.size() == 1 &&
             summary.retained_bytes > sizeof(d::WeakRemovalEffect),
         "Ordinary review lost exact records/provenance");
    const auto& effect = summary.effects.front();
    need(effect.before.ordinary_override == "ordinary" && effect.before.projection.empty() &&
             effect.before.decision_context == FoldSourceContext::Emission &&
             effect.before.decision_source == "caller-a-copy" && effect.after.ordinary_override.empty() &&
             effect.after.projection == "default" && effect.after.decision_context == FoldSourceContext::Member &&
             effect.after.decision_source == "caller-a" && effect.ordinary_choice &&
             effect.ordinary_choice->target_member_id == "target-a" && effect.effective_decision_changes,
         "Ordinary removal did not disclose the exact inherited weak default");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        d::apply_weak_removal(editor, review, image, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !editor.can_undo(), "Cancelled ordinary removal changed history");
    need(d::apply_weak_removal(editor, copy, image), "Ordinary removal failed");
    check_canonical(before, editor.draft());
    need(editor.undo_labels().size() == 1 && weak_externals(editor.draft()).ordinary_overrides.empty() &&
             weak_externals(editor.draft()).projections.size() == 1 &&
             // With no ordinary override left, the records need only weak-externals version 1.
             editor.draft().required_features().at("weak-externals") == 1,
         "Ordinary removal changed dependencies or gate");
    Listing listing(editor.draft(), image.get());
    const auto input =
        d::project_symbol_input(editor.draft(), *image, listing, "caller-a-copy", {}, nullptr, true, "unit-a");
    const auto field = std::ranges::find(input.references, std::string("call"), &d::Reference::native_id);
    need(field != input.references.end() && field->weak_target && field->native_ordinary_override.empty(),
         "Live input did not reveal inherited weak expression");
    save_project_new(editor.draft().materialize(), root / "reveal-weak-project");
    need(!export_project(load_project_snapshot(root / "reveal-weak-project"), *image, root / "reveal-weak-package")
              .blocked,
         "Revealed weak default cannot export");
    need(editor.undo() && !editor.is_dirty() && weak_externals(editor.draft()).ordinary_overrides.size() == 1 &&
             editor.redo(),
         "Ordinary removal did not undo/redo atomically");
    auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save ordinary override removal"));
    editor.mark_saved(saved.snapshot);
    need(!editor.is_dirty() && editor.undo() && editor.redo() && !editor.is_dirty(),
         "Saved ordinary removal was not adopted exactly");
    refuses([&] { d::apply_weak_removal(editor, review, image); }, "revision is stale");

    // Removing a declaration only cascades through weak projections. Explicit
    // ordinary occurrence decisions are independent evidence and remain stored.
    detail::RevisionEditor cascade(original);
    const auto cascade_review = d::prepare_weak_removal(cascade.draft(), image, remove_declaration(true));
    need(cascade_review.summary().removed_ordinary_overrides.empty() &&
             cascade_review.summary().removed_projections == std::vector<StableId>{"default"} &&
             cascade_review.summary().effects.size() == 2,
         "Declaration cascade included independent ordinary intent");
    const auto active = std::ranges::find(cascade_review.summary().effects, std::string("caller-a-copy"),
                                          &d::WeakRemovalEffect::source);
    need(active != cascade_review.summary().effects.end() && !active->effective_decision_changes &&
             active->before.ordinary_override == "ordinary" && active->after.ordinary_override == "ordinary",
         "Declaration removal changed a surviving ordinary override");
    need(d::apply_weak_removal(cascade, cascade_review, image), "Version2 cascade failed");
    check_canonical(before, cascade.draft());
    const auto remaining = weak_externals(cascade.draft());
    need(remaining.declarations.empty() && remaining.projections.empty() && remaining.ordinary_overrides.size() == 1,
         "Version2 cascade removed unrelated ordinary evidence");
    save_project_new(cascade.draft().materialize(), root / "cascade-project");
    need(!export_project(load_project_snapshot(root / "cascade-project"), *image, root / "cascade-package").blocked,
         "Version2 cascade cannot export");

    // Invert precedence: a weak occurrence can reveal an explicit ordinary
    // member default, which must not be confused with absence.
    auto inverted = p;
    auto& records = inverted.extra_tables.back().rows;
    records[1][5] = R"({"version":1,"declaration":"decl","context":"emission","source":"caller-a-copy","addend":0})";
    records[2][5] =
        R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"member","source":"caller-a"})";
    detail::RevisionEditor inherited(save_variant(inverted, "inverted-project"));
    const auto inherited_review = d::prepare_weak_removal(inherited.draft(), image, remove_projection("default"));
    const auto& inherited_effect = inherited_review.summary().effects.front();
    need(inherited_effect.before.projection == "default" && inherited_effect.after.ordinary_override == "ordinary" &&
             inherited_effect.after.decision_context == FoldSourceContext::Member &&
             inherited_effect.after.decision_source == "caller-a" && inherited_effect.effective_decision_changes,
         "Weak removal lost explicit ordinary member provenance");
    need(d::apply_weak_removal(inherited, inherited_review, image), "Inherited ordinary removal failed");
    save_project_new(inherited.draft().materialize(), root / "reveal-ordinary-project");
    need(!export_project(load_project_snapshot(root / "reveal-ordinary-project"), *image,
                         root / "reveal-ordinary-package")
              .blocked,
         "Revealed ordinary default cannot export");
    detail::RevisionEditor member(save_variant(inverted, "member-project"));
    const auto member_review = d::prepare_weak_removal(member.draft(), image, remove_ordinary());
    need(member_review.summary().effects.size() == 2 && member_review.summary().effects.front().future_default &&
             member_review.summary().effects.front().before.ordinary_override == "ordinary" &&
             member_review.summary().effects.front().after.ordinary_override.empty() &&
             member_review.summary().effects.front().effective_decision_changes &&
             !member_review.summary().effects.back().effective_decision_changes &&
             member_review.summary().effects.back().after.projection == "default",
         "Ordinary member removal lost future defaults or changed a weak occurrence");
    need(d::apply_weak_removal(member, member_review, image) && member.undo() && !member.is_dirty(),
         "Ordinary member review not one reversible edit");

    auto disabled = inverted;
    std::erase_if(disabled.extra_tables.back().rows, [](const auto& row) { return row[1] != "weak-reference-v2"; });
    const auto occurrence = std::ranges::find(disabled.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    need(occurrence != disabled.fold_emissions.end(), "Missing disabled ordinary context");
    occurrence->enabled = false;
    occurrence->required = false;
    detail::RevisionEditor disabled_editor(save_variant(disabled, "disabled-project"));
    const auto disabled_review = d::prepare_weak_removal(disabled_editor.draft(), image, remove_ordinary());
    const auto disabled_effect = std::ranges::find(disabled_review.summary().effects, std::string("caller-a-copy"),
                                                   &d::WeakRemovalEffect::source);
    need(disabled_effect != disabled_review.summary().effects.end() && !disabled_effect->active &&
             disabled_effect->before.ordinary_override == "ordinary" &&
             disabled_effect->after.ordinary_override.empty() && disabled_effect->effective_decision_changes,
         "Disabled ordinary default effect omitted");
    need(d::apply_weak_removal(disabled_editor, disabled_review, image), "Disabled ordinary default removal failed");

    // No declarations exist here: ordinary evidence and a local branch are
    // still removable without changing the saved canonical arithmetic.
    auto alone = p;
    std::erase_if(alone.extra_tables.back().rows, [](const auto& row) { return row[1] != "weak-reference-v2"; });
    ordinary(alone, "ordinary-branch", "jump", "emission", "branch-a-copy");
    detail::RevisionEditor plain(save_variant(alone, "alone-project"));
    const auto plain_before = plain.draft();
    const auto plain_review = d::prepare_weak_removal(plain.draft(), image, remove_ordinary("ordinary-branch"));
    need(plain_review.summary().effects.size() == 1 && plain_review.summary().effects[0].original.addend == 5 &&
             plain_review.summary().effects[0].before.ordinary_override == "ordinary-branch" &&
             plain_review.summary().effects[0].after.ordinary_override.empty(),
         "Local branch ordinary decision confused with absence");
    need(d::apply_weak_removal(plain, plain_review, image), "Ordinary-only branch removal failed");
    check_canonical(plain_before, plain.draft());
    const auto final_review = d::prepare_weak_removal(plain.draft(), image, remove_ordinary());
    need(d::apply_weak_removal(plain, final_review, image), "Final ordinary-only removal failed");
    save_project_new(plain.draft().materialize(), root / "plain-project");
    need(!export_project(load_project_snapshot(root / "plain-project"), *image, root / "plain-package").blocked,
         "Ordinary-only removal cannot export");
    need(weak_externals(plain.draft()).ordinary_overrides.empty() &&
             !plain.draft().required_features().contains("weak-externals"),
         "Final removal kept a feature no record needs");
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
                            ("diffzilla-weak-removal-" +
                             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence directory must be new");
        scalar(root / "scalar");
        folded(root / "folded");
        ordinary_view(root / "ordinary-view");
        version_two(root / "version-two");
        if (!retain)
            fs::remove_all(root);
        std::cout
            << "Reviewed weak removal: exact scope, inheritance, canonical intent, proofs and atomic history passed\n";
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
        {"ordinary_view", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); ordinary_view(root / "ordinary-view"); }},
        {"version_two", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); version_two(root / "version-two"); }},
    });
}
