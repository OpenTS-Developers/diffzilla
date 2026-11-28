#include "../src/diff_project.hpp"
#include "../src/diff_project_weak.hpp"
#include "../src/diff_weak_validation.hpp"
#include "../src/revision_editor.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include <chrono>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"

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
    } catch (const ValidationError& error) {
        need(std::string_view(error.what()).find(message) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(message));
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Live weak review", std::string(64, 'a'), "64"}}});
    else
        source->rows.push_back({"weak-source", "Live weak review", std::string(64, 'a'), "64"});
    p.extra_tables.push_back({"evidence/weak-live.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string id = "decl", std::string fallback = "external", std::string unit = "unit",
                 std::string kind = "module", std::string fallback_kind = "symbol", unsigned search = 2,
                 std::string name = "_Weak")
{
    p.extra_tables.back().rows.push_back({id, "weak-external-v1", fallback, "weak-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + kind + "\",\"unit\":\"" + unit +
                                              "\",\"name\":\"" + name + "\",\"fallback_kind\":\"" + fallback_kind +
                                              "\",\"search\":" + std::to_string(search) + "}"});
}
void projection(Project& p, std::string id = "projection", std::string ref = "field", std::string decl = "decl",
                std::int32_t addend = 0, std::string context = "canonical", std::string source = "")
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", ref, "weak-source", "2",
                                          "{\"version\":1,\"declaration\":\"" + decl + "\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":" + std::to_string(addend) +
                                              "}"});
}
ProjectReadView retain(const Project& p, const fs::path& path)
{
    save_project_new(p, path);
    return load_project_read_view(path);
}
d::SymbolInput capture(const ProjectReadView& p, const PeImage& image, std::string_view id, std::string_view unit = {})
{
    Listing listing(p, &image);
    return d::project_symbol_input(p, image, listing, id, {}, nullptr, true, unit);
}
void compare_emitted(const ProjectReadView& p, const PeImage& image, const d::SymbolInput& target,
                     const Project& source, std::string_view expected_name = {})
{
    const auto unit = d::symbol_unit(p, target);
    const auto emitted = prepare_unit_export(source, unit, image);
    const auto object = d::parse_coff(emit_coff(emitted.plan).bytes);
    const auto base = d::read_symbol(object, d::select_base_symbol(object, p, target));
    auto options = d::CompareOptions{};
    options.criteria.relax_externals = false;
    const auto result = d::compare(target, base, options);
    if (!result.complete || result.strict_percent != 100) {
        for (const auto& diagnostic : result.diagnostics)
            std::cerr << diagnostic << "\n";
        for (const auto& diagnostic : target.diagnostics)
            std::cerr << diagnostic << "\n";
    }
    need(result.complete && result.strict_percent == 100, "Live projection differs from actual emitted object");
    need(target.bytes == image.read(Rva{static_cast<std::uint32_t>(target.address - image.image_base())},
                                    static_cast<std::size_t>(target.size)),
         "Live projection rewrote original bytes");
    if (!expected_name.empty()) {
        const auto& field = target.references.front();
        need(field.target_name == expected_name && field.weak_target && !field.target_address &&
                 !field.target_storage && !field.target_absolute_value && !field.target_value_hash &&
                 !field.local_target_offset && field.native_target.starts_with("weak:") && !field.native_id.empty(),
             "Live weak expression acquired a linked address or lost native identity");
        auto decorated = target;
        d::resolve_reference_addresses(decorated, p, nullptr, unit);
        need(!decorated.references.front().target_address && !decorated.references.front().target_value_hash,
             "Name resolver assigned a destination to conditional weak expression");
        auto wrong = base;
        wrong.references.front().weak_target->search = field.weak_target->search == 1 ? 2 : 1;
        const auto changed = d::compare(target, wrong, options);
        need(changed.complete && changed.strict_percent < 100 && changed.code_only_percent < 100,
             "Changed weak resolver contract was excused as a mapping-only cause");
        auto evidence = options;
        evidence.criteria.name = false;
        evidence.criteria.mapped_address = true;
        need(!d::compare(target, base, evidence).complete,
             "Mapped-address-only criteria resolved a conditional weak destination");
        evidence.criteria.mapped_address = false;
        evidence.criteria.data_value = true;
        need(!d::compare(target, base, evidence).complete,
             "Data-value-only criteria inferred conditional weak contents");
        if (field.weak_target->fallback_location == d::Location::Defined) {
            auto external = base;
            external.references.front().weak_target->fallback_location = d::Location::Undefined;
            external.references.front().weak_target->fallback_storage.reset();
            need(d::compare(target, external, options).strict_percent < 100,
                 "Known fallback storage was silently relaxed");
            auto relaxed = options;
            relaxed.criteria.relax_externals = true;
            need(d::compare(target, external, relaxed).strict_percent == 100,
                 "Optional extern relaxation was not respected");
        }
    }
    need(p.work_stats().legacy_materializations == 0, "Live capture flattened its retained revision");
}
void physical(const fs::path& root)
{
    fs::create_directories(root / "baseline");
    testing::DiffFixture fixture(root / "baseline", true);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p);
    projection(p);
    const auto before = p.references;
    const auto view = retain(p, root / "plain");
    const auto target = capture(view, image, "entry");
    compare_emitted(view, image, target, p, "_Weak");
    need(target.references.front().weak_target->fallback_location == d::Location::Undefined,
         "Ownerless external became a defined fallback");
    need(p.references.front().target_id == before.front().target_id &&
             p.references.front().addend == before.front().addend &&
             p.references.front().observed_target == before.front().observed_target,
         "Live routing changed canonical decisions");
    auto negative = p;
    negative.symbols.push_back(
        {"neighbor", "_Neighbor", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    negative.extra_tables.back().rows.clear();
    declaration(negative, "decl", "neighbor");
    projection(negative, "projection", "field", "decl", -4);
    const auto neg = retain(negative, root / "negative");
    const auto neg_input = capture(neg, image, "entry");
    compare_emitted(neg, image, neg_input, negative, "_Weak");
    need(neg_input.references.front().addend == -4, "Live projection recomputed a signed reviewed addend");
    auto owned = p;
    const auto section =
        std::ranges::find_if(owned.sections, [](const auto& s) { return s.start.value == 0x2000; })->id;
    owned.contributions.push_back({"data", "unit", section, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 1});
    owned.symbols.back().contribution_id = "data";
    const auto local = retain(owned, root / "defined");
    const auto local_input = capture(local, image, "entry");
    compare_emitted(local, image, local_input, owned, "_Weak");
    need(local_input.references.front().weak_target->fallback_storage == d::Storage::ReadOnlyData,
         "Defined fallback lost its selected unit storage");
    auto one_past = owned;
    one_past.symbols.back().rva = Rva{0x2008};
    one_past.references.front().addend = -8;
    one_past.extra_tables.back().rows.pop_back();
    projection(one_past, "projection", "field", "decl", -8);
    const auto end_model = retain(one_past, root / "one-past");
    const auto end_input = capture(end_model, image, "entry");
    compare_emitted(end_model, image, end_input, one_past, "_Weak");
    need(end_input.references.front().weak_target->fallback_location == d::Location::Defined,
         "One-past fallback lost its residual-section definition");
    auto foreign_local = p;
    foreign_local.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    foreign_local.contributions.push_back(
        {"foreign-data", "other", section, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 1});
    foreign_local.symbols.back().contribution_id = "foreign-data";
    foreign_local.symbols.back().binding = SymbolBinding::Local;
    foreign_local.symbols.push_back(
        {"fallback", "_Fallback", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    foreign_local.extra_tables.back().rows.clear();
    declaration(foreign_local, "decl", "fallback");
    projection(foreign_local);
    const auto illegal_local = retain(foreign_local, root / "foreign-local");
    refuses([&] { capture(illegal_local, image, "entry"); }, "mapped local destination");
    auto zero_bss = owned;
    zero_bss.contributions.back().kind = SectionKind::Bss;
    const auto bss_model = retain(zero_bss, root / "zero-bss");
    const auto bss_input = capture(bss_model, image, "entry");
    compare_emitted(bss_model, image, bss_input, zero_bss, "_Weak");
    need(bss_input.references.front().weak_target->fallback_storage == d::Storage::Bss,
         "Zero BSS lost its defined fallback");
    auto collision = p;
    collision.extra_tables.back().rows.clear();
    declaration(collision, "decl", "external", "unit", "module", "symbol", 2, "Entry");
    projection(collision);
    const auto name_collision = retain(collision, root / "name-collision");
    refuses([&] { capture(name_collision, image, "entry"); }, "collides with an emitted non-weak definition");
    collision = p;
    collision.symbols.push_back(
        {"weak:decl", "_Collision", {}, {}, Rva{0x2008}, SymbolBinding::External, SymbolKind::Data});
    const auto id_collision = retain(collision, root / "id-collision");
    refuses([&] { capture(id_collision, image, "entry"); }, "derived weak identity");
    collision = p;
    collision.extra_tables.back().rows.pop_back();
    collision.symbols.push_back({"ordinary", "_Weak", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    collision.references.front().target_id = "ordinary";
    const auto raw_collision = retain(collision, root / "raw-collision");
    refuses([&] { capture(raw_collision, image, "entry"); }, "non-weak reference collides");
    auto scoped = p;
    scoped.extra_tables.back().rows.clear();
    scoped.comparison_units = {{"a", "unit", "A", "unit.obj", {}, {}}, {"b", "unit", "B", "other.obj", {}, {}}};
    declaration(scoped, "decl-a", "external", "a", "unit", "symbol", 1, "_Scoped");
    declaration(scoped, "decl-b", "external", "b", "unit", "symbol", 3, "_Scoped");
    projection(scoped, "proj-a", "field", "decl-a");
    const auto scope_model = retain(scoped, root / "scope");
    const auto scoped_input = capture(scope_model, image, "entry", "a");
    compare_emitted(scope_model, image, scoped_input, scoped, "_Scoped");
    need(scoped_input.references.front().weak_target->search == 1, "Equal weak names were coalesced across units");
    refuses([&] { capture(scope_model, image, "entry"); }, "select a comparison unit");
    refuses([&] { capture(scope_model, image, "entry", "b"); }, "does not own this physical layout");
    auto unused = p;
    unused.extra_tables.back().rows.pop_back();
    const auto no_projection = retain(unused, root / "unused");
    const auto ordinary = capture(no_projection, image, "entry");
    need(!ordinary.references.front().weak_target && ordinary.references.front().target_name == "_External",
         "An unreferenced declaration became a global name rewrite");
    compare_emitted(no_projection, image, ordinary, unused);
    auto bad = p;
    bad.symbols.back().rva = Rva{image.image_size()};
    bad.references.front().observed_target.reset();
    bad.references.front().target_id = "entry";
    bad.references.front().addend = static_cast<std::int64_t>(image.image_size()) - 0x1000;
    const auto outside = retain(bad, root / "outside");
    refuses([&] { capture(outside, image, "entry"); }, "outside original image");
    bad = owned;
    bad.contributions.back().size = 1;
    bad.symbols.back().rva = Rva{0x2002};
    bad.references.front().addend = -2;
    bad.extra_tables.back().rows.pop_back();
    projection(bad, "projection", "field", "decl", -2);
    const auto wrong_owner = retain(bad, root / "wrong-owner");
    refuses([&] { capture(wrong_owner, image, "entry"); }, "outside its declared owner");
    bad = owned;
    bad.contributions.back().kind = SectionKind::Bss;
    bad.contributions.back().rva = Rva{0x3000};
    bad.contributions.back().section_id =
        std::ranges::find_if(bad.sections, [](const auto& section) { return section.start.value == 0x3000; })->id;
    bad.symbols.back().rva = Rva{0x3000};
    bad.references.front().addend = -0x1000;
    bad.extra_tables.back().rows.pop_back();
    projection(bad, "projection", "field", "decl", -0x1000);
    const auto nonzero = retain(bad, root / "nonzero-bss");
    refuses([&] { capture(nonzero, image, "entry"); }, "nonzero original");
    bad = p;
    bad.symbols.back().rva = Rva{0x2001};
    bad.references.front().observed_target.reset();
    const auto wrong_bytes = retain(bad, root / "wrong-bytes");
    refuses([&] { capture(wrong_bytes, image, "entry"); }, "arithmetic disagree");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    Listing listing(view, &image);
    bool cancelled = false;
    try {
        d::project_symbol_input(view, image, listing, "entry", {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled live weak capture continued");

    detail::RevisionEditor editor(load_project_snapshot(root / "plain"));
    const auto old = editor.draft();
    MetadataOperation rename{MetadataKind::Evidence,
                             "decl",
                             EditMode::Update,
                             {{"detail", "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"_"
                                         "ChangedWeak\",\"fallback_kind\":\"symbol\",\"search\":2}"}}};
    need(editor.apply(std::vector<Operation>{rename}, "Change weak primary").changed,
         "Weak metadata edit was not adopted");
    const auto current = editor.draft();
    need(current.mapping_digest() == old.mapping_digest(), "Draft control unexpectedly changed saved origin identity");
    need(capture(current, image, "entry").references.front().target_name == "_ChangedWeak" &&
             capture(old, image, "entry").references.front().target_name == "_Weak",
         "Live projection used saved-origin digest as current revision identity");
    need(editor.undo() && capture(editor.draft(), image, "entry").references.front().target_name == "_Weak",
         "Weak projection undo reused stale contract");
    need(editor.redo() && capture(editor.draft(), image, "entry").references.front().target_name == "_ChangedWeak",
         "Weak projection redo lost current contract");
}
void routed(const fs::path& root)
{
    fs::create_directories(root / "baseline");
    testing::DiffRoutingFixture fixture(root / "baseline");
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p, "a", "target-a", "unit-a", "unit", "member", 2, "_WeakA");
    declaration(p, "b", "target-b", "unit-b", "unit", "member", 3, "_WeakB");
    declaration(p, "b-default", "target-b", "unit-b", "unit", "member", 1, "_DefaultB");
    declaration(p, "foreign", "target-b", "unit-a", "unit", "member", 1, "_WeakForeign");
    projection(p, "a-proj", "call", "a", 0, "member", "caller-a");
    projection(p, "b-proj", "call", "b-default", 0, "member", "caller-b");
    projection(p, "b-exact", "call", "b", 0, "emission", "caller-b-copy");
    projection(p, "weak-incoming", "incoming-call", "a");
    projection(p, "slot-proj", "slot", "foreign", 1);
    projection(p, "recurse", "recursion", "a", 0, "member", "target-a");
    testing::DiffRoutingFixture::reverify(p, image);
    const auto model = retain(p, root / "project");
    for (const auto* id : {"caller-a-copy", "caller-b-copy", "target-a-copy", "incoming", "data-symbol"}) {
        const auto input = capture(model, image, id);
        compare_emitted(model, image, input, p,
                        std::string_view(id) == "caller-b-copy" ? "_WeakB"
                        : std::string_view(id) == "data-symbol" ? "_WeakForeign"
                                                                : "_WeakA");
    }
    need(capture(model, image, "caller-b-copy").references.front().weak_target->search == 3,
         "Member default overrode an exact emission decision");
    need(capture(model, image, "data-symbol").references.front().weak_target->fallback_location ==
             d::Location::Undefined,
         "Foreign logical fallback borrowed original physical storage");
    auto tail = fixture.project;
    enable(tail);
    tail.symbols.push_back(
        {"end-symbol", "_End", {}, "caller-code", Rva{0x1006}, SymbolBinding::External, SymbolKind::Data});
    declaration(tail, "tail-decl", "end-symbol", "unit-a", "unit", "symbol", 2, "_WeakEnd");
    projection(tail, "tail-proj", "incoming-call", "tail-decl", 0x1a);
    std::erase_if(tail.fold_choices, [](const auto& choice) { return choice.id == "incoming-route"; });
    testing::DiffRoutingFixture::reverify(tail, image);
    const auto tail_model = retain(tail, root / "withdrawn-tail");
    const auto tail_input = capture(tail_model, image, "incoming");
    compare_emitted(tail_model, image, tail_input, tail, "_WeakEnd");
    need(tail_input.references.front().weak_target->fallback_location == d::Location::Undefined,
         "Withdrawn physical tail supplied a nonexistent fallback section");
    auto bad = p;
    std::erase_if(bad.fold_choices, [](const auto& choice) { return choice.id == "caller-b-override"; });
    testing::DiffRoutingFixture::reverify(bad, image);
    const auto conflict = retain(bad, root / "conflict");
    refuses([&] { capture(conflict, image, "caller-b-copy"); }, "effective fold choice");
    bad = p;
    declaration(bad, "branch-weak", "branch-a", "unit-a", "unit", "member", 2, "_WeakBranch");
    projection(bad, "branch-proj", "jump", "branch-weak", 5, "member", "branch-a");
    testing::DiffRoutingFixture::reverify(bad, image);
    const auto branch = retain(bad, root / "branch");
    refuses([&] { capture(branch, image, "branch-a-copy"); }, "A branch within a copy");
    bad = p;
    std::erase_if(bad.extra_tables.back().rows, [](const auto& row) { return row[0] == "a-proj"; });
    projection(bad, "canonical-only", "call", "a");
    testing::DiffRoutingFixture::reverify(bad, image);
    const auto canonical = retain(bad, root / "canonical");
    need(!capture(canonical, image, "caller-a-copy").references.front().weak_target,
         "Canonical projection leaked into a copied occurrence");
    bad = p;
    std::ranges::find(bad.fold_groups, std::string("targets"), &FoldGroup::id)->verification_digest.clear();
    const auto load_proof = preview_fold_verification(bad, image, "loads");
    need(load_proof.valid, "Unrelated source control has no valid physical proof");
    verify_fold(bad, image, "loads", load_proof.dependency_digest);
    const auto stale = retain(bad, root / "stale");
    refuses([&] { capture(stale, image, "incoming"); }, "current fold verification record");
    Listing stale_listing(stale, &image);
    const auto whole_unit = d::ProjectWeakDeclarations::prepare(stale);
    refuses([&] { whole_unit.unit("unit-a", image, stale_listing); }, "current fold verification record");
    const auto unrelated = capture(stale, image, "load-a-copy");
    const auto original_object = d::load_coff(fixture.package / "objects/unit.obj");
    const auto original_input =
        d::read_symbol(original_object, d::select_base_symbol(original_object, stale, unrelated));
    auto exact = d::CompareOptions{};
    exact.criteria.relax_externals = false;
    const auto partial = d::compare(unrelated, original_input, exact);
    need(partial.complete && partial.strict_percent == 100 && !unrelated.references.front().weak_target,
         "An unrelated unused weak fallback blocked the selected symbol's valid comparison");
    bad = p;
    std::ranges::find(bad.fold_emissions, std::string("caller-b-copy"), &FoldEmission::id)->enabled = false;
    testing::DiffRoutingFixture::reverify(bad, image);
    const auto disabled = retain(bad, root / "disabled");
    refuses([&] { capture(disabled, image, "caller-b-copy"); }, "disabled");
}

void unit_declarations(const fs::path& root)
{
    fs::create_directories(root / "baseline");
    testing::DiffFixture fixture(root / "baseline", true);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p);
    projection(p);
    const auto view = retain(p, root / "project");
    Listing listing(view, &image);
    auto context = d::ProjectWeakDeclarations::prepare(view);
    const auto records = context.unit("unit", image, listing);
    need(context.recorded_count("unit") == 1 && records.size() == 1 && records.front().id == "decl",
         "Unit declaration identity/count was lost");
    const auto object = d::parse_coff(emit_coff(prepare_unit_export(p, "unit", image).plan).bytes);
    const auto compared =
        d::compare_weak_declarations(records, d::checked_object_weak_declarations(object), {true, false});
    need(compared.analysis_complete && compared.all_contracts_match,
         "Retained unit declarations differ from emitted records");
    refuses([&] { context.recorded_count("Unit"); }, "Weak declaration unit");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    SymbolPatch name;
    name.name = "NamedFloatByUser";
    need(editor.apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, name}}, "Rename fallback")
             .changed,
         "Fallback rename failed");
    const auto newer_view = editor.draft();
    Listing newer_listing(newer_view, &image);
    const auto newer = d::ProjectWeakDeclarations::prepare(newer_view);
    need(view.digest() == newer_view.digest() &&
             context.unit("unit", image, listing).front().contract.fallback_name == "_External" &&
             newer.unit("unit", image, newer_listing).front().contract.fallback_name == "NamedFloatByUser",
         "Unit context cached by saved-origin digest or renamed a user float");
    // A run's weak reads serve repeated units of one revision once, and a different revision with the same digest
    // reads again rather than reusing them.
    d::ProjectWeakReads reads;
    need(context.unit("unit", image, listing, nullptr, &reads).front().contract.fallback_name == "_External" &&
             context.unit("unit", image, listing, nullptr, &reads).front().contract.fallback_name == "_External" &&
             reads.captures == 1,
         "Run weak reads were not reused for one revision");
    need(newer.unit("unit", image, newer_listing, nullptr, &reads).front().contract.fallback_name ==
                 "NamedFloatByUser" &&
             reads.captures == 2,
         "Run weak reads served another revision");
    NativeTaskControl control;
    bool called = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "capture-unit-weak-declarations" && !called) {
            called = true;
            context = newer;
        }
    };
    const auto retained = context.unit("unit", image, listing, &control);
    need(called && retained.front().contract.fallback_name == "_External",
         "Unit capture followed a caller-replaced context");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)newer.unit("unit", image, newer_listing, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled unit capture continued");
    const auto plain = load_project_read_view(fixture.root);
    cancelled = false;
    try {
        (void)d::ProjectWeakDeclarations::prepare(plain, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Empty metadata preparation ignored cancellation");
    std::vector<std::byte> wrong_bytes(image.bytes().begin(), image.bytes().end());
    wrong_bytes.at(0x200) ^= std::byte{1};
    const auto wrong_image = parse_pe(std::move(wrong_bytes));
    refuses([&] { newer.unit("unit", wrong_image, newer_listing); }, "verified original image");

    auto scoped = p;
    scoped.extra_tables.back().rows.clear();
    scoped.comparison_units = {{"a", "unit", "A", "unit.obj", {}, {}, {}},
                               {"b", "unit", "unit", "other.obj", {}, {}, {}}};
    declaration(scoped, "a-decl", "external", "a", "unit", "symbol", 1, "_Scoped");
    declaration(scoped, "b-decl", "external", "b", "unit", "symbol", 3, "_Scoped");
    const auto scoped_view = retain(scoped, root / "scoped");
    Listing scoped_listing(scoped_view, &image);
    const auto units = d::ProjectWeakDeclarations::prepare(scoped_view);
    need(units.recorded_count("a") == 1 && units.recorded_count("b") == 1 &&
             units.unit("a", image, scoped_listing).front().contract.search == 1 &&
             units.unit("b", image, scoped_listing).front().contract.search == 3,
         "Equal names were coalesced across unit scopes");
    refuses([&] { units.recorded_count("unit"); }, "several objects");
    need(view.work_stats().legacy_materializations == 0 && newer_view.work_stats().legacy_materializations == 0 &&
             scoped_view.work_stats().legacy_materializations == 0,
         "Unit capture materialized the project");
}
std::vector<std::byte> literal_weak_object(bool bad = false, bool direct = false, std::uint16_t data_type = 6,
                                           std::string fallback_name = "__real@3fa00000",
                                           std::string primary_name = "_Weak")
{
    std::vector<std::byte> payload{std::byte{0}, std::byte{0}, std::byte{0},    std::byte{0},
                                   std::byte{0}, std::byte{0}, std::byte{0xa0}, std::byte{0x3f}};
    if (bad)
        payload[4] = std::byte{1};
    Section code{
        "code",
        ".text",
        Rva{0x1000},
        1,
        SectionKind::Code,
        InitializedData{{std::byte{0xa1}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}}}};
    Section data{"constant", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{payload}};
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
        {"fallback",
         std::move(fallback_name),
         SymbolBinding::External,
         SymbolKind::Data,
         DefinedSymbol{"constant", 4},
         {}},
        {"weak",
         std::move(primary_name),
         SymbolBinding::External,
         SymbolKind::Data,
         WeakUndefinedSymbol{"fallback", 2},
         {}}};
    auto raw = emit_coff(ExportPlan({code, data}, symbols,
                                    {{"code-field", "code", 1, RelocationKind::Dir32, direct ? "fallback" : "weak", 0},
                                     {"data-prefix", "constant", 0, RelocationKind::Dir32, "fallback", 0}}))
                   .bytes;
    const auto u32 = [&](std::size_t at) {
        std::uint32_t result = 0;
        for (unsigned n = 0; n < 4; ++n)
            result |= std::to_integer<unsigned>(raw.at(at + n)) << (8 * n);
        return result;
    };
    const auto relocation = u32(20 + 40 + 24);
    raw.at(relocation + 8) = std::byte(data_type & 255);
    raw.at(relocation + 9) = std::byte(data_type >> 8);
    return raw;
}
std::size_t definition(const d::Object& object, std::string_view name)
{
    const auto selected = d::find_definition(object, name);
    need(selected.has_value(), "Fixture definition is missing");
    return *selected;
}
void literal_weak_values(const fs::path& root)
{
    const auto good = d::parse_coff(literal_weak_object());
    const auto input = d::read_symbol(good, definition(good, "Entry"));
    need(d::compare(input, input).complete && d::compare(input, input).strict_percent == 100,
         "Known value-named weak fallback cannot match");
    for (const auto type : {std::uint16_t{0}, std::uint16_t{6}}) {
        const auto object = d::parse_coff(literal_weak_object(false, false, type));
        const auto r = d::checked_object_weak_declarations(object);
        need(r.size() == 1 && r.front().diagnostics.empty(), "No-op/nonoverlapping field broke a literal value proof");
    }
    for (const auto direct : {false, true}) {
        const auto object = d::parse_coff(literal_weak_object(false, direct, 0x7777));
        const auto read = d::read_symbol(object, definition(object, "Entry"));
        need(!d::compare(read, read).complete, "Unknown-width earlier field was assumed not to overlap a literal");
    }
    const auto bad = d::parse_coff(literal_weak_object(true));
    const auto bad_input = d::read_symbol(bad, definition(bad, "Entry"));
    need(!d::compare(bad_input, bad_input).complete, "Value-named weak fallback matched different stored bits");
    const auto records = d::checked_object_weak_declarations(bad);
    need(records.size() == 1 && !records.front().diagnostics.empty() &&
             !d::compare_weak_declarations(records, records).analysis_complete,
         "Unit declaration checks hid a mismatched literal value");
    const auto user = d::parse_coff(literal_weak_object(true, false, 6, "UserFloat"));
    need(d::checked_object_weak_declarations(user).front().diagnostics.empty(),
         "A user-named constant acquired a generated value name");
    const auto conditional = d::parse_coff(literal_weak_object(false, false, 6, "UserFloat", "__real@3fa00000"));
    const auto conditional_input = d::read_symbol(conditional, definition(conditional, "Entry"));
    need(!d::compare(conditional_input, conditional_input).complete,
         "A conditional weak primary acquired an unconditional literal value");
    fs::create_directories(root / "baseline");
    testing::DiffFixture fixture(root / "baseline", true);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    enable(p);
    declaration(p);
    projection(p);
    const auto name = d::real_literal_name(image.read(Rva{0x2000}, 4), d::RealNameFormat::RawBits);
    need(name.has_value(), "Missing exact bit-name fixture");
    p.symbols.back().name = *name;
    auto view = retain(p, root / "good");
    Listing listing(view, &image);
    need(d::ProjectWeakDeclarations::prepare(view).unit("unit", image, listing).size() == 1,
         "Original literal value evidence was refused");
    auto rejected = p;
    rejected.references.push_back(
        {"rejected-literal", {}, Rva{0x2000}, RelocationKind::Dir32, {}, 0, {}, diffzilla::ReferenceState::Rejected});
    const auto rejected_view = retain(rejected, root / "rejected-literal");
    Listing rejected_listing(rejected_view, &image);
    need(d::ProjectWeakDeclarations::prepare(rejected_view).unit("unit", image, rejected_listing).size() == 1,
         "A rejected numeric field was reopened as a symbolic literal");
    const auto rejected_rows = rejected_view.references();
    const auto rejected_row =
        std::ranges::find(rejected_rows, std::string("rejected-literal"), &ProjectReference::id);
    need(rejected_row != rejected_rows.end() && rejected_row->state == diffzilla::ReferenceState::Rejected,
         "Literal validation changed a rejected decision");
    auto symbolic = rejected;
    const auto rdata =
        std::ranges::find_if(symbolic.sections, [](const auto& section) { return section.start.value == 0x2000; });
    need(rdata != symbolic.sections.end(), "Missing literal owner section");
    symbolic.contributions.push_back({"literal-data", "unit", rdata->id, Rva{0x2000}, 4, SectionKind::ReadOnlyData, 4});
    symbolic.symbols.back().contribution_id = "literal-data";
    symbolic.references.back().contribution_id = "literal-data";
    symbolic.references.back().target_id = "entry";
    symbolic.references.back().state = diffzilla::ReferenceState::Accepted;
    const auto symbolic_view = retain(symbolic, root / "symbolic-literal");
    Listing symbolic_listing(symbolic_view, &image);
    refuses([&] { d::ProjectWeakDeclarations::prepare(symbolic_view).unit("unit", image, symbolic_listing); },
            "symbolic field");
    auto wide = symbolic;
    wide.references.pop_back();
    const auto wide_name = d::real_literal_name(image.read(Rva{0x2000}, 8), d::RealNameFormat::RawBits);
    need(wide_name.has_value(), "Missing wide value-name fixture");
    wide.symbols.back().name = *wide_name;
    const auto wide_view = retain(wide, root / "wide-literal");
    Listing wide_listing(wide_view, &image);
    refuses([&] { d::ProjectWeakDeclarations::prepare(wide_view).unit("unit", image, wide_listing); },
            "declared owner");
    auto altered = image.read(Rva{0x2000}, 4);
    altered[0] ^= std::byte{1};
    const auto altered_name = d::real_literal_name(altered, d::RealNameFormat::RawBits);
    need(altered_name.has_value(), "Missing altered bit-name fixture");
    p.symbols.back().name = *altered_name;
    view = retain(p, root / "bad");
    Listing bad_listing(view, &image);
    refuses([&] { d::ProjectWeakDeclarations::prepare(view).unit("unit", image, bad_listing); }, "stored bytes");
    refuses([&] { capture(view, image, "entry"); }, "stored bytes");
}

void compiler_literal_review(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    const auto object = d::parse_coff(literal_weak_object());
    const auto primary = std::ranges::find(object.symbols(), std::string("_Weak"), &d::Symbol::name);
    need(primary != object.symbols().end(), "Missing real weak primary");
    const auto record = d::capture_weak_record(object, static_cast<std::size_t>(primary - object.symbols().begin()));
    const std::vector<std::byte> value{std::byte{0}, std::byte{0}, std::byte{0xa0}, std::byte{0x3f}};
    need(image.read(Rva{0x2000}, 4) != value, "Compiler literal test needs a changed original value");
    const auto patched = [&](std::optional<std::vector<std::byte>> bytes) {
        auto p = fixture.project;
        enable(p);
        p.required_features["post-link-patches"] = 1;
        p.symbols.back().name = "__real@3fa00000";
        const auto digest = bytes ? "\"" + sha256(*bytes) + "\"" : "null";
        CsvDocument table{"evidence/literal-compiler.csv", metadata_schema(MetadataKind::Evidence).header,
            {{"literal-patch", "post-link-patch-v1", p.image.id, "weak-source", "3",
              "{\"version\":1,\"location\":\"rva\",\"offset\":8192,\"size\":4,\"preimage_sha256\":" + digest +
                  ",\"note\":\"Synthetic literal compiler value\"}"}}};
        if (bytes) {
            std::string hex;
            for (const auto byte : *bytes) {
                const auto n = std::to_integer<unsigned>(byte);
                hex += "0123456789abcdef"[n >> 4]; hex += "0123456789abcdef"[n & 15];
            }
            table.rows.push_back({"literal-bytes", "post-link-preimage-v1", "literal-patch", "weak-source", "4",
                "{\"version\":1,\"offset\":0,\"bytes\":\"" + hex + "\"}"});
        }
        p.extra_tables.push_back(std::move(table));
        return p;
    };
    const auto p = patched(value);
    const auto good = retain(p, root / "chosen-literal");
    const auto captured = d::capture_weak_fallback(good, image, object, record, "external");
    need(captured.name == "__real@3fa00000" && captured.rva == Rva{0x2000},
         "Compiler literal review lost exact mapped identity");
    need(good.work_stats().legacy_materializations == 0 && image.read(Rva{0x2000}, 4) != value,
         "Compiler literal review flattened its mapping or rewrote the original image");
    auto wrong_value = value; wrong_value[0] = std::byte{1};
    const auto wrong = retain(patched(wrong_value), root / "wrong-literal");
    refuses([&] { d::capture_weak_fallback(wrong, image, object, record, "external"); }, "stored bytes");
    const auto unknown = retain(patched(std::nullopt), root / "unknown-literal");
    refuses([&] { d::capture_weak_fallback(unknown, image, object, record, "external"); }, "unknown preimage");
    const auto counterfeit = d::parse_coff(literal_weak_object(true));
    const auto bad_primary = std::ranges::find(counterfeit.symbols(), std::string("_Weak"), &d::Symbol::name);
    need(bad_primary != counterfeit.symbols().end(), "Missing counterfeit primary");
    const auto bad_record = d::capture_weak_record(counterfeit,
        static_cast<std::size_t>(bad_primary - counterfeit.symbols().begin()));
    refuses([&] { d::capture_weak_fallback(good, image, counterfeit, bad_record, "external"); }, "recorded compiler literal");
}

void storage(const fs::path& root)
{
    fs::create_directories(root);
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    auto p = testing::lifecycle_proved_switch_project(image);
    enable(p);
    declaration(p, "decl", "function", "module");
    projection(p, "projection", "entry0", "decl", 16);
    try {
        testing::reprove_switch_storage(p, image);
    } catch (const ValidationError&) {
        // A refused proof keeps the old row; the capture must still refuse.
    }
    const auto model = retain(p, root / "project");
    refuses([&] { capture(model, image, "function"); }, "function-owned storage field");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"physical", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); physical(root / "physical"); }},
        {"unit_declarations", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); unit_declarations(root / "unit-capture"); }},
        {"literal_weak_values", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); literal_weak_values(root / "literal-weak"); }},
        {"compiler_literal_review", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); compiler_literal_review(root / "compiler-literal-review"); }},
        {"routed", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); routed(root / "routed"); }},
        {"storage", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); storage(root / "storage"); }},
    });
}
