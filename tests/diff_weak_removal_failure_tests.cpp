#include "../src/diff_ordinary_repair.hpp"
#include "../src/diff_weak_declaration_repair.hpp"
#include "../src/diff_weak_removal.hpp"
#include "../src/diff_weak_repair.hpp"
#include "../src/project_read_access.hpp"
#include "../src/revision_editor.hpp"
#include "allocation_counter.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/metadata.hpp"
#include <chrono>
#include <iostream>
#ifdef _DEBUG
#error Run weak removal allocation injection only in Release.
#endif
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
void complete_intents(std::span<const d::WeakDecisionEffect> effects)
{
    for (const auto& effect : effects) {
        need(effect.before_intent && effect.after_intent && effect.before_intent_problem.empty() &&
                 effect.after_intent_problem.empty(),
             "Recovered context lost its resolved intent");
        const auto check = [&](const detail::ReferenceIntent& actual, const d::WeakDecisionExpression& expression) {
            detail::ReferenceIntent expected;
            expected.target = effect.original.target_id;
            expected.target_anchor = TargetValue{Rva{0x2000}};
            expected.original_destination = 0x2000;
            expected.addend = effect.original.addend;
            if (!expression.projection.empty()) {
                expected.kind = detail::ReferenceIntentKind::Weak;
                expected.target = "weak:" + expression.declaration;
                expected.name = expression.weak_name;
                expected.projection = expression.projection;
                expected.declaration = expression.declaration;
                expected.fallback = expression.fallback;
                expected.fallback_name = expression.fallback_name;
                expected.fallback_kind = expression.fallback_kind;
                expected.search = expression.search;
                expected.addend = expression.addend;
            }
            need(actual == expected, "Recovered context changed exact target/addend/weak intent");
        };
        check(*effect.before_intent, effect.before);
        check(*effect.after_intent, effect.after);
    }
}

void complete_review(const d::WeakRemoval& review, bool cascade, bool ordinary)
{
    const auto& s = review.summary();
    complete_intents(s.effects);
    if (ordinary)
        need(s.removed_ordinary_overrides == std::vector<StableId>{"ordinary"} &&
                 s.removed_ordinary_records.size() == 1 && s.removed_projections.empty() && s.effects.size() == 1 &&
                 s.effects[0].before.ordinary_override == "ordinary" && s.effects[0].after.ordinary_override.empty() &&
                 s.effects[0].original.target_id == "external" && s.effects[0].effective_decision_changes,
             "Recovered ordinary removal review lost decision facts");
    else
        need(s.removed_projections == std::vector<StableId>{"projection"} && s.removed_projection_records.size() == 1 &&
                 s.effects.size() == 1 && s.effects[0].before.weak_name == "_Weak" &&
                 s.effects[0].before.projection == "projection" && s.effects[0].after.projection.empty() &&
                 s.effects[0].original.target_id == "external" && s.effects[0].effective_decision_changes,
             "Recovered removal review lost decision facts");
    need(s.removed_declarations.size() == (cascade ? 1u : 0u) &&
             s.removed_declaration_records.size() == s.removed_declarations.size(),
         "Recovered removal review lost dependent roster");
}
void complete_apply(detail::RevisionEditor& editor, const std::string& expected, bool cascade)
{
    need(editor.undo_labels().size() == 1 && editor.is_dirty() &&
             editor.prepare_save("Check fault result").after_digest() == expected,
         "Recovered removal changed canonical files/history");
    const auto model = weak_externals(editor.draft());
    need(model.projections.empty() && model.ordinary_overrides.empty() &&
             model.declarations.size() == (cascade ? 0u : 1u),
         "Recovered removal deleted the wrong roster");
}
void run(const ProjectSnapshot& snapshot, const std::shared_ptr<const PeImage>& image, bool cascade,
         bool ordinary = false)
{
    const d::WeakRemovalRequest request{
        ordinary ? d::WeakRemovalKind::OrdinaryOverride
                 : (cascade ? d::WeakRemovalKind::Declaration : d::WeakRemovalKind::Projection),
        ordinary ? "ordinary" : (cascade ? "decl" : "projection"), cascade};
    detail::RevisionEditor baseline_editor(snapshot);
    const auto before = baseline_editor.draft();
    begin_allocations();
    auto baseline = d::prepare_weak_removal(before, image, request);
    const auto prepare_count = end_allocations().calls;
    complete_review(baseline, cascade, ordinary);
    begin_allocations();
    need(d::apply_weak_removal(baseline_editor, baseline, image), "Baseline apply failed");
    const auto apply_count = end_allocations().calls;
    const auto expected = baseline_editor.prepare_save("Expected files").after_digest();
    complete_apply(baseline_editor, expected, cascade);
    need(prepare_count && apply_count, "Missing fault positions");
    std::size_t prepare_refused = 0, apply_refused = 0;
    for (std::uint64_t n = 0; n < prepare_count; ++n) {
        detail::RevisionEditor recovered(snapshot);
        const auto initial = recovered.draft();
        std::optional<d::WeakRemoval> result;
        fail_allocation_after(n);
        try {
            result = d::prepare_weak_removal(initial, image, request);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const bool triggered = end_allocation_failure();
        need(triggered, "Prepare fault position did not execute");
        if (result) {
            complete_review(*result, cascade, ordinary);
            need(d::apply_weak_removal(recovered, *result, image), "Recovered capability apply failed");
            complete_apply(recovered, expected, cascade);
        } else
            ++prepare_refused;
        need(before.digest() == snapshot.project().digest, "Prepare fault changed retained origin");
    }
    for (std::uint64_t n = 0; n < apply_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto initial = editor.draft();
        const auto review = d::prepare_weak_removal(initial, image, request);
        bool success = false;
        fail_allocation_after(n);
        try {
            success = d::apply_weak_removal(editor, review, image);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        const bool triggered = end_allocation_failure();
        need(triggered, "Apply fault position did not execute");
        if (success)
            complete_apply(editor, expected, cascade);
        else {
            ++apply_refused;
            need(detail::ProjectReadAccess::same_source(initial, editor.draft()) && !editor.can_undo() &&
                     !editor.can_redo() && !editor.is_dirty(),
                 "Failed removal partially published history/model");
        }
    }
    need(prepare_refused && apply_refused, "Missing allocation refusals");
    need(load_project_snapshot(snapshot.project().root).project().digest == snapshot.project().digest,
         "Fault test changed saved files");
    std::cout << (ordinary ? "ordinary" : (cascade ? "declaration cascade" : "projection")) << ": " << prepare_count
              << " prepare positions (" << prepare_refused << " refused); " << apply_count << " apply positions ("
              << apply_refused << " refused)\n";
}

d::Object compiled_repair(const PeImage& image)
{
    Section section{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    return d::parse_coff(
        emit_coff(
            ExportPlan(
                {section},
                {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                 {"fallback", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
                 {"weak",
                  "_WeakData",
                  SymbolBinding::External,
                  SymbolKind::Data,
                  WeakUndefinedSymbol{"fallback", 2},
                  {}}},
                {{"field", "code", 1, RelocationKind::Dir32, "weak", 0}}))
            .bytes);
}
void run_repair(const ProjectSnapshot& snapshot, const std::shared_ptr<const PeImage>& image, bool ordinary)
{
    const auto object = compiled_repair(*image);
    const auto definition = d::find_definition(object, "Entry");
    need(definition.has_value(), "Missing fault fixture definition");
    const d::WeakRepairRequest request{"entry", "unit", "field", "external", *definition, 1, {}};
    const auto check_review = [&](const d::WeakRepair& review) {
        const auto& s = review.summary();
        complete_intents(s.effects);
        need(s.changed && s.creates_declaration && bool(s.replaced_ordinary) == ordinary && s.effects.size() == 1 &&
                 s.effects[0].after.projection == s.projection && s.effects[0].effective_decision_changes &&
                 s.weak_name == "_WeakData" && s.original_target == "external" && s.original_addend == 0 &&
                 s.projected_addend == 0 && s.effects[0].before.ordinary_override == (ordinary ? "ordinary" : ""),
             "Recovered repair lost exact review facts");
        if (ordinary)
            need(s.replaced_ordinary->id == "ordinary" && s.replaced_ordinary->provenance == "source:2",
                 "Recovered repair lost replaced ordinary provenance");
    };
    detail::RevisionEditor baseline(snapshot);
    begin_allocations();
    const auto review = d::prepare_weak_repair(baseline.draft(), image, object, request);
    const auto prepare_count = end_allocations().calls;
    check_review(review);
    begin_allocations();
    const auto applied = d::apply_weak_repair(baseline, review, image, object);
    const auto apply_count = end_allocations().calls;
    need(applied, "Repair baseline failed");
    const auto expected = baseline.prepare_save("Expected repair files").after_digest();
    const auto check_apply = [&](detail::RevisionEditor& editor) {
        need(editor.is_dirty() && editor.undo_labels().size() == 1 &&
                 editor.prepare_save("Check recovered repair").after_digest() == expected,
             "Recovered repair differs from expected files/history");
        const auto model = weak_externals(editor.draft());
        need(model.ordinary_overrides.empty() && model.projections.size() == 1 &&
                 model.declarations.size() == (ordinary ? 2u : 1u) &&
                 editor.draft().references()[0].target_id == "external" && editor.draft().references()[0].addend == 0 &&
                 editor.draft().references()[0].observed_target == Rva{0x2000},
             "Recovered repair changed canonical intent or dropped unused declarations");
    };
    check_apply(baseline);
    std::size_t prepare_refused = 0, apply_refused = 0;
    for (std::uint64_t n = 0; n < prepare_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto initial = editor.draft();
        std::optional<d::WeakRepair> recovered;
        fail_allocation_after(n);
        try {
            recovered = d::prepare_weak_repair(initial, image, object, request);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Repair prepare fault did not execute");
        need(detail::ProjectReadAccess::same_source(initial, editor.draft()) && !editor.can_undo() &&
                 !editor.is_dirty(),
             "Failed repair prepare changed live state");
        if (recovered) {
            check_review(*recovered);
            need(d::apply_weak_repair(editor, *recovered, image, object), "Recovered repair apply failed");
            check_apply(editor);
        } else
            ++prepare_refused;
    }
    for (std::uint64_t n = 0; n < apply_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto initial = editor.draft();
        const auto ready = d::prepare_weak_repair(initial, image, object, request);
        bool success = false;
        fail_allocation_after(n);
        try {
            success = d::apply_weak_repair(editor, ready, image, object);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Repair apply fault did not execute");
        if (success)
            check_apply(editor);
        else {
            ++apply_refused;
            need(detail::ProjectReadAccess::same_source(initial, editor.draft()) && !editor.can_undo() &&
                     !editor.can_redo() && !editor.is_dirty(),
                 "Failed repair partially adopted model/history");
        }
    }
    need(prepare_refused && apply_refused, "Missing repair allocation refusals");
    need(load_project_snapshot(snapshot.project().root).project().digest == snapshot.project().digest,
         "Repair injection changed saved files");
    std::cout << (ordinary ? "ordinary replacement" : "ordinary to weak") << ": " << prepare_count
              << " prepare positions (" << prepare_refused << " refused); " << apply_count << " apply positions ("
              << apply_refused << " refused)\n";
}

void run_ordinary(const ProjectSnapshot& snapshot, const std::shared_ptr<const PeImage>& image, bool weak)
{
    const d::OrdinaryRepairRequest request{"unit", "field", FoldSourceContext::Canonical, {}};
    const auto check_review = [&](const d::OrdinaryRepair& review) {
        const auto& s = review.summary();
        complete_intents(s.effects);
        need(s.changed && s.adds_project_feature == !weak && bool(s.replaced_projection) == weak &&
                 bool(s.retained_declaration) == weak && s.effects.size() == 1 &&
                 s.effects[0].after.ordinary_override == s.ordinary && s.effects[0].effective_decision_changes &&
                 s.original.target_id == "external" && s.original.addend == 0 && !s.absolute &&
                 s.original_word == 0x402000 && s.intended_value == 0x2000 && s.file_offset == 0x201 &&
                 !s.evidence_source.empty(),
             "Recovered ordinary review lost exact facts");
        if (weak)
            need(s.replaced_projection->id == "projection" && s.retained_declaration->id == "decl",
                 "Recovered ordinary review lost retained weak contract");
    };
    detail::RevisionEditor baseline(snapshot);
    begin_allocations();
    const auto review = d::prepare_ordinary_repair(baseline.draft(), image, request);
    const auto prepare_count = end_allocations().calls;
    check_review(review);
    begin_allocations();
    const auto applied = d::apply_ordinary_repair(baseline, review, image);
    const auto apply_count = end_allocations().calls;
    need(applied, "Ordinary baseline apply failed");
    const auto expected = baseline.prepare_save("Expected ordinary files").after_digest();
    const auto check_apply = [&](detail::RevisionEditor& editor) {
        need(editor.is_dirty() && editor.undo_labels().size() == 1 &&
                 editor.prepare_save("Recovered ordinary files").after_digest() == expected,
             "Recovered ordinary state differs from expected files/history");
        const auto model = weak_externals(editor.draft());
        need(model.ordinary_overrides.size() == 1 && model.projections.empty() &&
                 model.declarations.size() == (weak ? 1u : 0u) &&
                 editor.draft().required_features().at("weak-externals") == 1 &&
                 editor.draft().references()[0].target_id == "external" && editor.draft().references()[0].addend == 0 &&
                 editor.draft().references()[0].observed_target == Rva{0x2000},
             "Recovered ordinary edit changed canonical intent/dependencies");
    };
    check_apply(baseline);
    std::size_t prepare_refused = 0, apply_refused = 0;
    for (std::uint64_t n = 0; n < prepare_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto initial = editor.draft();
        std::optional<d::OrdinaryRepair> result;
        fail_allocation_after(n);
        try {
            result = d::prepare_ordinary_repair(initial, image, request);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Ordinary prepare fault did not execute");
        need(detail::ProjectReadAccess::same_source(initial, editor.draft()) && !editor.is_dirty() &&
                 !editor.can_undo() && !editor.can_redo(),
             "Ordinary prepare partially published");
        if (result) {
            check_review(*result);
            need(d::apply_ordinary_repair(editor, *result, image), "Recovered ordinary apply failed");
            check_apply(editor);
        } else
            ++prepare_refused;
    }
    for (std::uint64_t n = 0; n < apply_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto initial = editor.draft();
        const auto ready = d::prepare_ordinary_repair(initial, image, request);
        bool success = false;
        fail_allocation_after(n);
        try {
            success = d::apply_ordinary_repair(editor, ready, image);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Ordinary apply fault did not execute");
        if (success)
            check_apply(editor);
        else {
            ++apply_refused;
            need(detail::ProjectReadAccess::same_source(initial, editor.draft()) && !editor.is_dirty() &&
                     !editor.can_undo() && !editor.can_redo(),
                 "Ordinary apply partially published");
        }
    }
    need(prepare_refused && apply_refused, "Missing ordinary allocation refusals");
    need(load_project_snapshot(snapshot.project().root).project().digest == snapshot.project().digest,
         "Ordinary injection changed saved files");
    std::cout << (weak ? "weak to ordinary" : "new ordinary") << ": " << prepare_count << " prepare positions ("
              << prepare_refused << " refused); " << apply_count << " apply positions (" << apply_refused
              << " refused)\n";
}

void run_declaration(const ProjectSnapshot& snapshot, const std::shared_ptr<const PeImage>& image, bool update)
{
    const auto object = d::parse_coff(
        emit_coff(
            ExportPlan(
                {},
                {{"fallback", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
                 {"weak",
                  update ? "_Weak" : "_UnusedNew",
                  SymbolBinding::External,
                  SymbolKind::Data,
                  WeakUndefinedSymbol{"fallback", 3},
                  {}}},
                {}))
            .bytes);
    const auto found = std::ranges::find_if(object.symbols(), [](const auto& r) { return r.weak.has_value(); });
    need(found != object.symbols().end(), "Missing fault fixture weak primary");
    const d::WeakDeclarationRepairRequest request{"unit", update ? "decl" : "", "external",
                                                  static_cast<std::size_t>(found - object.symbols().begin())};
    const auto check_review = [&](const d::WeakDeclarationRepair& r) {
        const auto& s = r.summary();
        complete_intents(s.effects);
        need(s.changed && s.after.search == 3 && s.after.fallback_id == "external" &&
                 s.fields.size() == (update ? 1u : 0u) && s.affected_projections == (update ? 1u : 0u),
             "Recovered declaration lost reviewed facts");
    };
    detail::RevisionEditor baseline(snapshot);
    begin_allocations();
    const auto review = d::prepare_weak_declaration_repair(baseline.draft(), image, object, request);
    const auto prepare_count = end_allocations().calls;
    check_review(review);
    begin_allocations();
    const auto applied = d::apply_weak_declaration_repair(baseline, review, image, object);
    const auto apply_count = end_allocations().calls;
    need(applied, "Declaration baseline did not apply");
    const auto expected = baseline.prepare_save("Expected declaration files").after_digest();
    const auto check_apply = [&](detail::RevisionEditor& editor) {
        need(editor.undo_labels().size() == 1 && editor.is_dirty() &&
                 editor.prepare_save("Recovered declaration").after_digest() == expected,
             "Recovered declaration differs from full expected history/files");
        const auto model = weak_externals(editor.draft());
        need(model.declarations.size() == 1 && model.projections.size() == (update ? 1u : 0u) &&
                 model.declarations[0].search == 3 && editor.draft().references()[0].target_id == "external" &&
                 editor.draft().references()[0].addend == 0 &&
                 editor.draft().references()[0].observed_target == Rva{0x2000},
             "Recovered declaration changed canonical references or projections");
    };
    check_apply(baseline);
    std::size_t prepare_refused = 0, apply_refused = 0;
    for (std::uint64_t n = 0; n < prepare_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto before = editor.draft();
        std::optional<d::WeakDeclarationRepair> result;
        fail_allocation_after(n);
        try {
            result = d::prepare_weak_declaration_repair(before, image, object, request);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Declaration prepare allocation did not execute");
        need(detail::ProjectReadAccess::same_source(before, editor.draft()) && !editor.is_dirty() &&
                 !editor.can_undo() && !editor.can_redo(),
             "Declaration prepare partially published");
        if (result) {
            check_review(*result);
            need(d::apply_weak_declaration_repair(editor, *result, image, object),
                 "Recovered declaration failed to apply");
            check_apply(editor);
        } else
            ++prepare_refused;
    }
    for (std::uint64_t n = 0; n < apply_count; ++n) {
        detail::RevisionEditor editor(snapshot);
        const auto before = editor.draft();
        const auto ready = d::prepare_weak_declaration_repair(before, image, object, request);
        bool success = false;
        fail_allocation_after(n);
        try {
            success = d::apply_weak_declaration_repair(editor, ready, image, object);
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Declaration apply allocation did not execute");
        if (success)
            check_apply(editor);
        else {
            ++apply_refused;
            need(detail::ProjectReadAccess::same_source(before, editor.draft()) && !editor.is_dirty() &&
                     !editor.can_undo() && !editor.can_redo(),
                 "Declaration apply partially published");
        }
    }
    need(prepare_count && apply_count && prepare_refused && apply_refused, "Missing declaration fault controls");
    need(load_project_snapshot(snapshot.project().root).project().digest == snapshot.project().digest,
         "Declaration fault test modified saved files");
    std::cout << (update ? "shared declaration" : "unused declaration") << ": " << prepare_count
              << " prepare positions (" << prepare_refused << " refused); " << apply_count << " apply positions ("
              << apply_refused << " refused)\n";
}

} // namespace
int main()
{
    fs::path root;
    try {
        root =
            fs::temp_directory_path() / ("diffzilla-weak-removal-fault-" +
                                         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Temporary root exists");
        testing::DiffFixture fixture(root, true);
        auto project = fixture.project;
        project.schema_version = 3;
        project.required_features["weak-externals"] = 1;
        project.extra_tables = {
            {"sources.csv",
             metadata_schema(MetadataKind::Source).header,
             {{"source", "Synthetic weak removal", sha256("Weak removal"), "2"}}},
            {"evidence/weak-removal.csv",
             metadata_schema(MetadataKind::Evidence).header,
             {{"decl", "weak-external-v1", "external", "source", "1",
               R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"},
              {"projection", "weak-reference-v1", "field", "source", "2",
               R"({"version":1,"declaration":"decl","context":"canonical","source":"","addend":0})"}}}};
        save_project_new(project, root / "fault-project");
        const auto snapshot = load_project_snapshot(root / "fault-project");
        const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
        run(snapshot, image, false);
        run(snapshot, image, true);
        project.required_features["weak-externals"] = 1;
        project.extra_tables.back().rows.back() = {
            "ordinary",
            "weak-reference-v2",
            "field",
            "source",
            "2",
            R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"};
        save_project_new(project, root / "ordinary-fault-project");
        run(load_project_snapshot(root / "ordinary-fault-project"), image, false, true);
        run_repair(load_project_snapshot(fixture.root), image, false);
        run_repair(load_project_snapshot(root / "ordinary-fault-project"), image, true);
        run_ordinary(load_project_snapshot(fixture.root), image, false);
        run_ordinary(snapshot, image, true);
        run_declaration(load_project_snapshot(fixture.root), image, false);
        run_declaration(snapshot, image, true);
        fs::remove_all(root);
        std::cout << "Weak removal allocation failures: atomic refusal or complete identical result passed\n";
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        std::cerr << e.what() << "\nEvidence: " << root << "\n";
        return 1;
    }
}
