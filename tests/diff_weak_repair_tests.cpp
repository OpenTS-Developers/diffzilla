#include "../src/diff_weak_repair.hpp"
#include "../src/revision_editor.hpp"
#include "claim_fixture.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/weak.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include <chrono>
#include <cstdlib>
#include <fstream>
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
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
std::size_t definition(const d::Object& object, std::string_view name)
{
    const auto found = d::find_definition(object, name);
    need(found.has_value(), "Missing fixture definition: " + std::string(name));
    return *found;
}
d::Object compiled(const PeImage& image, std::string fallback = "_External", Rva address = Rva{0x2000},
                   std::int32_t addend = 0, unsigned search = 2)
{
    Section section{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
        {"fallback", fallback, SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{address}, {}},
        {"weak", "_WeakData", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"fallback", search}, {}}};
    return d::parse_coff(emit_coff(ExportPlan({section}, std::move(symbols),
                                              {{"field", "code", 1, RelocationKind::Dir32, "weak", addend}}))
                             .bytes);
}
d::WeakRepairRequest request(const d::Object& object, std::string fallback = "external")
{
    return {"entry", "unit", "field", std::move(fallback), definition(object, "Entry"), 1, {}};
}
void scalar(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    const auto snapshot = load_project_snapshot(fixture.root);
    detail::RevisionEditor editor(snapshot);
    const auto object = compiled(*image);
    const auto before = editor.draft();
    need(object.raw_bytes().size() > 0, "Missing immutable raw capture");
    const auto review = d::prepare_weak_repair(editor.draft(), image, object, request(object));
    need(review.summary().changed && review.summary().creates_declaration && review.summary().creates_projection &&
             review.summary().original_destination == 0x2000 && review.summary().projected_addend == 0,
         "Wrong reviewed plan");
    need(!editor.is_dirty() && !editor.can_undo(), "Preflight mutated the editor");
    need(d::apply_weak_repair(editor, review, image, object), "Reviewed edit was not adopted");
    need(editor.undo_labels().size() == 1 && editor.draft().schema_version() == 3,
         "Review did not form one schema-upgrade history group");
    const auto weak = weak_externals(editor.draft());
    need(weak.declarations.size() == 1 && weak.projections.size() == 1, "Missing native weak rows");
    const auto& original = editor.draft().references()[0];
    need(original.target_id == "external" && original.addend == 0 && original.observed_target == Rva{0x2000} &&
             original.state == ReferenceState::Accepted,
         "Repair rewrote canonical binding or observations");
    Listing listing(editor.draft(), image.get());
    const auto target = d::project_symbol_input(editor.draft(), *image, listing, "entry");
    const auto base = d::read_symbol(object, definition(object, "Entry"));
    auto options = d::CompareOptions{};
    options.criteria.relax_externals = false;
    need(d::compare(target, base, options).complete && d::compare(target, base, options).strict_percent == 100,
         "Reviewed expression does not match captured record");
    const auto noop = d::prepare_weak_repair(editor.draft(), image, object, request(object));
    need(!noop.summary().changed && !d::apply_weak_repair(editor, noop, image, object) &&
             editor.undo_labels().size() == 1,
         "An identical review created provenance churn");
    need(editor.undo() && !editor.is_dirty() && editor.draft().schema_version() == 1 &&
             weak_externals(editor.draft()).declarations.empty(),
         "Single undo did not restore the original project");
    need(editor.redo() && weak_externals(editor.draft()).projections.size() == 1, "Redo lost reviewed weak projection");
    auto committed = commit_project_changes(editor.base(), editor.prepare_save("Save reviewed weak expression"));
    editor.mark_saved(committed.snapshot);
    write(root / "reviewed.obj", object.raw_bytes());
    const auto exported = export_module(committed.snapshot, *image, "unit", root / "package");
    need(exported.exported == 1 && !exported.blocked, "Reviewed mapping cannot be independently exported");

    detail::RevisionEditor stale(snapshot);
    const auto old = d::prepare_weak_repair(stale.draft(), image, object, request(object));
    SymbolPatch patch;
    patch.display_name = "Changed label";
    need(stale.apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, patch}}, "Edit during review")
             .changed,
         "Stale fixture edit failed");
    refuses([&] { d::apply_weak_repair(stale, old, image, object); }, "revision is stale");
    need(stale.undo_labels().size() == 1 && weak_externals(stale.draft()).declarations.empty(),
         "Stale apply published partial metadata");
    detail::RevisionEditor untouched(snapshot);
    const auto exact = d::prepare_weak_repair(untouched.draft(), image, object, request(object));
    refuses([&] { d::apply_weak_repair(untouched, exact, image, compiled(*image, "_External", Rva{0x2000}, 0, 3)); },
            "image or object used for the review changed");
    need(!untouched.can_undo(), "Changed object refusal changed history");
    for (auto state : {ReferenceState::Rejected, ReferenceState::Unresolved}) {
        detail::RevisionEditor refused(snapshot);
        auto ref = refused.draft().references()[0];
        ref.state = state;
        need(refused.replace_references("Set review decision", {ref}), "Cannot prepare decision control");
        refuses([&] { d::prepare_weak_repair(refused.draft(), image, object, request(object)); },
                "existing accepted mapped field");
        need(refused.undo_labels().size() == 1, "Rejected review changed history");
    }
    auto bytes = std::vector<std::byte>(object.raw_bytes().begin(), object.raw_bytes().end());
    const auto primary =
        std::ranges::find_if(object.symbols(), [](const auto& symbol) { return symbol.weak.has_value(); });
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<std::uint32_t>(bytes[8 + n]) << (8 * n);
    bytes.at(table + primary->raw_index * 18 + 26) = std::byte{1};
    const auto reserved = d::parse_coff(bytes);
    refuses([&] { d::prepare_weak_repair(untouched.draft(), image, reserved, request(reserved)); }, "reserved bytes");
    auto noisy_bytes = std::vector<std::byte>(object.raw_bytes().begin(), object.raw_bytes().end());
    const auto read32 = [](const auto& input, std::size_t at) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n)
            value |= std::to_integer<std::uint32_t>(input.at(at + n)) << (8 * n);
        return value;
    };
    const auto put32 = [](auto& output, std::size_t at, std::uint32_t value) {
        for (unsigned n = 0; n < 4; ++n)
            output.at(at + n) = std::byte((value >> (8 * n)) & 255);
    };
    need(object.sections().size() == 1, "Raw overlap fixture needs one source section");
    const auto relocation_at = read32(noisy_bytes, 44);
    std::vector<std::byte> extra(noisy_bytes.begin() + relocation_at, noisy_bytes.begin() + relocation_at + 10);
    put32(extra, 0, 0); // Unknown field begins before the selected +1 word.
    extra[8] = extra[9] = std::byte{0xff};
    noisy_bytes.insert(noisy_bytes.begin() + relocation_at + 10, extra.begin(), extra.end());
    put32(noisy_bytes, 8, table + 10);
    noisy_bytes[52] = std::byte{2};
    const auto noisy = d::parse_coff(noisy_bytes);
    refuses([&] { d::prepare_weak_repair(untouched.draft(), image, noisy, request(noisy)); },
            "A relocation with an unknown width may overlap this field");
    noisy_bytes[relocation_at + 18] = noisy_bytes[relocation_at + 19] = std::byte{0};
    const auto noop_record = d::parse_coff(noisy_bytes);
    need(d::prepare_weak_repair(untouched.draft(), image, noop_record, request(noop_record)).summary().changed,
         "A COFF no-op relocation blocked a valid reviewed field");
    auto metadata_bytes = std::vector<std::byte>(object.raw_bytes().begin(), object.raw_bytes().end());
    const std::string metadata_name = ".debug$S";
    for (std::size_t n = 0; n < metadata_name.size(); ++n)
        metadata_bytes[20 + n] = std::byte(metadata_name[n]);
    const auto metadata = d::parse_coff(metadata_bytes);
    need(!d::find_definition(metadata, "Entry"), "Metadata definition was not excluded from normal pairing");
    // The negative control selects the captured raw primary explicitly.
    // A normal definition lookup intentionally refuses metadata sections.
    const auto metadata_request = request(object);
    refuses([&] { d::prepare_weak_repair(untouched.draft(), image, metadata, metadata_request); }, "metadata sections");
    need(!untouched.can_undo(), "Raw record controls changed history");
    auto off = request(object);
    off.base_offset = 2;
    refuses([&] { d::prepare_weak_repair(untouched.draft(), image, object, off); }, "overlapping");
    auto literal_project = snapshot.project();
    literal_project.symbols.push_back(
        {"literal", "__real@3f800000", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    save_project_new(literal_project, root / "wrong-literal");
    detail::RevisionEditor literal_editor(load_project_snapshot(root / "wrong-literal"));
    const auto literal = compiled(*image, "__real@3f800000");
    refuses([&] { d::prepare_weak_repair(literal_editor.draft(), image, literal, request(literal, "literal")); },
            "literal fallback name does not match original stored bytes");
    need(!literal_editor.can_undo(), "Literal identity refusal changed the draft");
    auto fixed_project = snapshot.project();
    fixed_project.schema_version = 3;
    fixed_project.required_features["absolute-references"] = 1;
    ProjectSymbol absolute;
    absolute.id = "fixed";
    absolute.name = "_Fixed";
    absolute.binding = SymbolBinding::External;
    absolute.absolute_value = 0x402000;
    fixed_project.symbols.push_back(absolute);
    fixed_project.references[0].target_id = "fixed";
    fixed_project.references[0].observed_target.reset();
    fixed_project.references[0].observed_absolute_value = 0x402000;
    save_project_new(fixed_project, root / "absolute");
    detail::RevisionEditor fixed(load_project_snapshot(root / "absolute"));
    refuses([&] { d::prepare_weak_repair(fixed.draft(), image, object, request(object)); }, "fixed-value references");
    need(!fixed.can_undo(), "Fixed-value refusal changed the draft");
    // A relocation with a library alias refers to that name already, so the alias has to go first.
    auto alias_project = fixture.project;
    alias_project.schema_version = 3;
    alias_project.required_features["weak-externals"] = 1;
    alias_project.modules.push_back({"oldnames-open", "oldnames/open", "oldnames/open.obj", "modules/oldnames-open.toml",
                                     ModuleOrigin::Library});
    alias_project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                                          {{"oldnames", "OLDNAMES.LIB (one record per byte)", std::string(64, 'a'), "64"}}});
    alias_project.extra_tables.push_back({"evidence/oldnames.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"alias", "weak-external-v1", "external", "oldnames", "1",
          R"({"version":1,"unit_kind":"module","unit":"oldnames-open","name":"_open","fallback_kind":"symbol","search":3})"}}});
    alias_project.references[0].alias_id = "alias";
    save_project_new(alias_project, root / "aliased");
    detail::RevisionEditor aliased(load_project_snapshot(root / "aliased"));
    refuses([&] { d::prepare_weak_repair(aliased.draft(), image, object, request(object)); }, "has the library alias _open. Clear the alias");
    need(!aliased.can_undo(), "The alias refusal changed the draft");
    const auto ordinary = d::load_coff(fixture.object_path);
    refuses([&] { d::prepare_weak_repair(untouched.draft(), image, ordinary, request(ordinary)); },
            "real COFF weak primary");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try {
        d::prepare_weak_repair(untouched.draft(), image, object, request(object), &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && !untouched.can_undo(), "Cancelled preflight continued");
    std::stop_source final_stop;
    NativeTaskControl final;
    final.stop_token = final_stop.get_token();
    final.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "weak-repair-ready")
            final_stop.request_stop();
    };
    cancelled = false;
    try {
        d::prepare_weak_repair(untouched.draft(), image, object, request(object), &final);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && !untouched.can_undo(), "Final-callback cancellation produced a review");
}

d::Object weak_field(const ExportPlan& plan, std::string_view field, std::string weak_name)
{
    std::vector<Section> sections(plan.sections().begin(), plan.sections().end());
    std::vector<Symbol> symbols(plan.symbols().begin(), plan.symbols().end());
    std::vector<diffzilla::Relocation> fields(plan.relocations().begin(), plan.relocations().end());
    auto at = std::ranges::find(fields, field, &diffzilla::Relocation::id);
    need(at != fields.end(), "Missing exported field for raw weak control");
    const auto fallback = at->target_symbol_id;
    symbols.push_back({"captured-weak",
                       std::move(weak_name),
                       SymbolBinding::External,
                       SymbolKind::Data,
                       WeakUndefinedSymbol{fallback, 2},
                       {}});
    at->target_symbol_id = "captured-weak";
    return d::parse_coff(emit_coff(ExportPlan(std::move(sections), std::move(symbols), std::move(fields))).bytes);
}
std::string proof(const ProjectReadView& model, std::string_view id)
{
    for (const auto& table : model.extra_tables())
        for (const auto& row : table.rows)
            if (row.size() == 6 && row[0] == id)
                return row[5];
    throw std::runtime_error("Missing proof descriptor");
}
void protected_storage(const fs::path& root)
{
    fs::create_directories(root);
    auto image = std::make_shared<const PeImage>(parse_pe(testing::lifecycle_switch_bytes()));
    auto project = testing::lifecycle_proved_switch_project(*image);
    save_project_new(project, root / "project");
    const auto prepared = prepare_unit_export(project, "module", *image);
    const auto object = weak_field(prepared.plan, "entry0", "_WeakSwitch");
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto symbol = definition(object, "_switch");
    const auto captured = d::read_rebuilt_symbol(object, symbol);
    need(captured.size >= 40, "Raw storage control did not retain the switch table envelope");
    d::WeakRepairRequest selected{"function", "module", "entry0", "function", symbol, 36, {}};
    refuses([&] { d::prepare_weak_repair(editor.draft(), image, object, selected); }, "function-owned storage field");
    need(!editor.can_undo() && !editor.is_dirty(), "Closed-storage refusal changed mapping/history");
}
// A new declaration belongs to a symbol that the function refers to, so the edit renews the proof of the function's
// tables. The section has a claim, which needs the original for such an edit.
void proof_in_a_section_with_a_claim(const fs::path& root)
{
    fs::create_directories(root);
    auto bytes = testing::lifecycle_switch_bytes();
    testing::put32(bytes, 0x211, 0x402000);
    auto image = std::make_shared<const PeImage>(parse_pe(bytes));
    auto project = testing::lifecycle_switch_project(*image);
    project.symbols.push_back({"external", "_External", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    project.references.push_back({"field", "allocation", Rva{0x1011}, RelocationKind::Dir32, "external", 0, Rva{0x2000}});
    project.schema_version = 3;
    project.required_features["function-owned-switch-storage"] = 2;
    auto descriptor = prepare_function_switch_storage_v2(project, *image, "function", testing::lifecycle_switch_detail(*image));
    project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"switch-proof", "function-owned-switch-storage-v2", "function", "proof-source", "1", std::move(descriptor)}}});
    save_project_new(project, root / "project");
    testing::save_claims(root / "project", *image, {testing::unrelated_claim(*image, "text", Rva{0x1180})});
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto old = proof(editor.draft(), "switch-proof");
    const auto object = weak_field(prepare_unit_export(editor.draft().materialize(), "module", *image).plan, "field", "_WeakExternal");
    const auto review = d::prepare_weak_repair(editor.draft(), image, object,
        {"function", "module", "field", "external", definition(object, "_switch"), 0x11, {}});
    need(std::ranges::find(review.summary().refreshed_proofs, std::string("switch-proof")) != review.summary().refreshed_proofs.end(),
         "The review does not renew the proof");
    need(d::apply_weak_repair(editor, review, image, object), "The review changed nothing");
    need(proof(editor.draft(), "switch-proof") != old, "The proof is not renewed");
}
void data_view_proof(const fs::path& root)
{
    fs::create_directories(root);
    auto image = std::make_shared<const PeImage>(testing::diff_data_view_image());
    auto project = testing::diff_data_view_project(*image);
    save_project_new(project, root / "project");
    write(root / "original.exe", image->bytes());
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
    write(root / "reviewed.obj", object.raw_bytes());
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto old_descriptor = proof(editor.draft(), "view-proof");
    d::WeakRepairRequest selected{"owner", "owner-module", "inside", "owner", definition(object, "_owner"), 8, {}};
    const auto review = d::prepare_weak_repair(editor.draft(), image, object, selected);
    need(std::ranges::find(review.summary().refreshed_proofs, std::string("view-proof")) !=
             review.summary().refreshed_proofs.end(),
         "Affected ordinary data-view proof was not reviewed");
    need(d::apply_weak_repair(editor, review, image, object), "Data-view repair was not adopted");
    need(proof(editor.draft(), "view-proof") != old_descriptor, "Data-view dependency digest did not refresh");
    const auto after = editor.draft().materialize();
    need(detail::ordinary_data_views(after, image.get()).size() > 0, "Refreshed proof did not validate");
    const auto references = editor.draft().references();
    const auto field = std::ranges::find(references, std::string("inside"), &ProjectReference::id);
    need(field != references.end() && field->target_id == "owner" && field->addend == 0,
         "Data-view refresh changed canonical field identity");
    need(editor.undo() && proof(editor.draft(), "view-proof") == old_descriptor && !editor.is_dirty(),
         "One undo did not restore the original data-view proof");
    need(editor.redo(), "Cannot restore reviewed data-view repair");
    const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save data-view weak review"));
    editor.mark_saved(saved.snapshot);
    const auto result = export_module(saved.snapshot, *image, "owner-module", root / "package");
    need(result.exported == 1 && !result.blocked, "Refreshed view proof cannot be exported");
}

void signed_expression(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    ProjectEditor source(load_project_snapshot(fixture.root));
    source.apply("Declare exact neighboring fallback", [](Project& p) {
        p.symbols.push_back({"neighbor", "_Neighbor", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    });
    const auto saved = commit_project_changes(source.base(), source.prepare_save("Store neighbor"));
    detail::RevisionEditor editor(saved.snapshot);
    const auto object = compiled(*image, "_Neighbor", Rva{0x2004}, -4);
    const auto review = d::prepare_weak_repair(editor.draft(), image, object, request(object, "neighbor"));
    need(review.summary().projected_addend == -4 && review.summary().original_addend == 0,
         "Signed expression changed original addend");
    need(d::apply_weak_repair(editor, review, image, object), "Signed projection was not adopted");
    need(editor.draft().references()[0].addend == 0 && weak_externals(editor.draft()).projections[0].addend == -4,
         "Signed projection was collapsed into canonical intent");
    const auto wrong = compiled(*image, "_Neighbor", Rva{0x2004}, 0);
    refuses([&] { d::prepare_weak_repair(editor.draft(), image, wrong, request(wrong, "neighbor")); },
            "changes the original intended destination");
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"compiler-review", "Synthetic compiler controls", std::string(64, 'd'), "16"}}});
    else
        source->rows.push_back({"compiler-review", "Synthetic compiler controls", std::string(64, 'd'), "16"});
    p.extra_tables.push_back({"evidence/weak-expected.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void weak_decl(Project& p, std::string fallback = "target-a", unsigned search = 2)
{
    p.extra_tables.back().rows.push_back({"expected-decl", "weak-external-v1", fallback, "compiler-review", "1",
                                          "{\"version\":1,\"unit_kind\":\"unit\",\"unit\":\"unit-a\",\"name\":\"_"
                                          "WeakTarget\",\"fallback_kind\":\"member\",\"search\":" +
                                              std::to_string(search) + "}"});
}
void weak_proj(Project& p, std::string id, std::string reference, std::string context, std::string source)
{
    p.extra_tables.back().rows.push_back({id, "weak-reference-v1", reference, "compiler-review", "2",
                                          "{\"version\":1,\"declaration\":\"expected-decl\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
void folded(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto expected = fixture.project;
    enable(expected);
    weak_decl(expected);
    weak_proj(expected, "expected-field", "call", "emission", "caller-a-copy");
    testing::DiffRoutingFixture::reverify(expected, *image);
    const auto object = d::parse_coff(emit_coff(prepare_unit_export(expected, "unit-a", *image).plan).bytes);
    d::WeakRepairRequest request{"caller-a-copy", "unit-a", "call", "target-a", definition(object, "_caller-a"), 1, {}};
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    const auto review = d::prepare_weak_repair(editor.draft(), image, object, request);
    need(review.summary().context == FoldSourceContext::Emission && review.summary().context_id == "caller-a-copy",
         "A copied field became a canonical/global decision");
    need(d::apply_weak_repair(editor, review, image, object), "Copied repair was not adopted");
    for (const auto& group : editor.draft().fold_groups())
        need(!group.verification_digest.empty() &&
                 group.verification_digest == fold_dependency_digest(editor.draft(), group.id),
             "Repair left a formerly current fold seal stale");
    for (const auto& member : editor.draft().fold_members())
        need(member.declaration == DeclarationStatus::Verified, "Repair changed declaration review status");
    Listing listing(editor.draft(), image.get());
    const auto target = d::project_symbol_input(editor.draft(), *image, listing, "caller-a-copy");
    const auto base = d::read_symbol(object, definition(object, "_caller-a"));
    need(d::compare(target, base).complete && d::compare(target, base).strict_percent == 100,
         "Copied repair does not match captured object");
    need(editor.undo() && !editor.is_dirty() && weak_externals(editor.draft()).declarations.empty(),
         "Copied repair was not one undo group");
    request.context = FoldSourceContext::Member;
    const auto member_review = d::prepare_weak_repair(editor.draft(), image, object, request);
    need(member_review.summary().context_id == "caller-a", "Member repair used an emission identity as a default");
    need(d::apply_weak_repair(editor, member_review, image, object), "Member default repair was not adopted");
    const auto member_records = weak_externals(editor.draft());
    need(member_records.projections.size() == 1 && member_records.projections[0].context == FoldSourceContext::Member,
         "Member default was broadened outside its explicit unit/context");

    // Real captured search change on one declaration affects both stored uses.
    auto shared = expected;
    weak_proj(shared, "expected-incoming", "incoming-call", "canonical", "");
    testing::DiffRoutingFixture::reverify(shared, *image);
    save_project_new(shared, root / "shared");
    detail::RevisionEditor both(load_project_snapshot(root / "shared"));
    auto changed = shared;
    auto& descriptor = changed.extra_tables.back().rows.front()[5];
    const auto key = descriptor.find("\"search\":2");
    need(key != std::string::npos, "Missing search control");
    descriptor.replace(key, std::string("\"search\":2").size(), "\"search\":3");
    testing::DiffRoutingFixture::reverify(changed, *image);
    const auto search3 = d::parse_coff(emit_coff(prepare_unit_export(changed, "unit-a", *image).plan).bytes);
    d::WeakRepairRequest update{"incoming", "unit-a", "incoming-call", "target-a", definition(search3, "_Incoming"),
                                1,          {}};
    const auto updated = d::prepare_weak_repair(both.draft(), image, search3, update);
    need(updated.summary().changes_declaration && updated.summary().affected_projections == 2,
         "Shared unit declaration impact was not reported");
    need(d::apply_weak_repair(both, updated, image, search3), "Shared search update failed");
    Listing both_listing(both.draft(), image.get());
    for (const auto* id : {"incoming", "caller-a-copy"}) {
        const auto input = d::project_symbol_input(both.draft(), *image, both_listing, id);
        const auto counterpart = d::read_symbol(search3, definition(search3, input.name));
        need(d::compare(input, counterpart).complete && d::compare(input, counterpart).strict_percent == 100,
             "Shared declaration update did not preserve every compatible use");
    }
    auto stale_project = fixture.project;
    std::ranges::find(stale_project.fold_groups, std::string("loads"), &FoldGroup::id)->verification_digest =
        std::string(64, 'f');
    save_project_new(stale_project, root / "unrelated-stale");
    detail::RevisionEditor partial(load_project_snapshot(root / "unrelated-stale"));
    const auto partial_review = d::prepare_weak_repair(partial.draft(), image, search3, update);
    need(std::ranges::find(partial_review.summary().cleared_proofs, std::string("loads")) !=
             partial_review.summary().cleared_proofs.end(),
         "Ordinary stale-fold invalidation was not included in the review");
    need(d::apply_weak_repair(partial, partial_review, image, search3),
         "Unrelated stale correspondence blocked a valid partial repair");
    const auto groups = partial.draft().fold_groups();
    need(std::ranges::find(groups, std::string("loads"), &FoldGroup::id)->verification_digest.empty(),
         "Partial repair silently retained an unrelated stale seal");
    auto broad = update;
    broad.selector = "caller-a-copy";
    broad.reference = "call";
    broad.base_symbol = definition(search3, "_caller-a");
    broad.context = FoldSourceContext::Member;
    refuses([&] { d::prepare_weak_repair(both.draft(), image, search3, broad); }, "already has an override");
}

void ordinary(Project& p, std::string context, std::string source, std::string id = "ordinary", bool scalar = false)
{
    p.required_features["weak-externals"] = 1;
    p.extra_tables.back().rows.push_back({id, "weak-reference-v2", scalar ? "field" : "call", "compiler-review", "3",
                                          "{\"version\":2,\"expression\":\"ordinary\",\"unit_kind\":\"" +
                                              std::string(scalar ? "module" : "unit") + "\",\"unit\":\"" +
                                              (scalar ? "unit" : "unit-a") + "\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\"}"});
}
void version_two_scalar(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture fixture(root, true);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto p = fixture.project;
    enable(p);
    ordinary(p, "canonical", "", "ordinary", true);
    save_project_new(p, root / "review-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "review-project"));
    const auto before = editor.draft();
    const auto object = compiled(*image);
    const auto review = d::prepare_weak_repair(before, image, object, request(object));
    const auto copy = review;
    const auto& s = review.summary();
    need(s.changed && s.replaced_ordinary && s.replaced_ordinary->id == "ordinary" &&
             s.replaced_ordinary->provenance == "compiler-review:3" && s.effects.size() == 1 &&
             s.effects[0].before.ordinary_override == "ordinary" && s.effects[0].after.projection == s.projection &&
             s.effects[0].effective_decision_changes &&
             s.before_expression.find("saved not-weak decision [ordinary]") != std::string::npos && s.retained_bytes > 0 &&
             !s.adds_project_feature,
         "Scalar replacement review lost ordinary evidence or effective context");
    need(!editor.can_undo() && !editor.is_dirty(), "Ordinary replacement preflight mutated the editor");
    std::stop_source stop;
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    cancelled.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "weak-repair-ready")
            stop.request_stop();
    };
    bool stopped = false;
    try {
        d::prepare_weak_repair(before, image, object, request(object), &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !editor.can_undo(), "Cancelled replacement review mutated history");
    need(d::apply_weak_repair(editor, copy, image, object), "Scalar ordinary-to-weak replacement failed");
    const auto weak = weak_externals(editor.draft());
    need(weak.ordinary_overrides.empty() && weak.declarations.size() == 1 && weak.projections.size() == 1 &&
             editor.undo_labels().size() == 1 && editor.draft().required_features().at("weak-externals") == 1,
         "Replacement was not one complete edit whose records need weak-externals version 1");
    const auto& original = editor.draft().references()[0];
    need(original.target_id == before.references()[0].target_id && original.addend == before.references()[0].addend &&
             original.observed_target == before.references()[0].observed_target &&
             original.state == before.references()[0].state,
         "Replacement rewrote canonical intent");
    refuses([&] { d::apply_weak_repair(editor, review, image, object); }, "revision is stale");
    need(editor.undo() && !editor.is_dirty() && weak_externals(editor.draft()).ordinary_overrides.size() == 1 &&
             weak_externals(editor.draft()).projections.empty() && editor.redo(),
         "One undo/redo did not restore ordinary evidence and weak replacement");
    const auto noop = d::prepare_weak_repair(editor.draft(), image, object, request(object));
    need(!noop.summary().changed && !noop.summary().replaced_ordinary &&
             !d::apply_weak_repair(editor, noop, image, object),
         "Identical version2 repair churned evidence");
    const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save atomic ordinary replacement"));
    editor.mark_saved(saved.snapshot);
    need(!editor.is_dirty() && editor.undo() && editor.redo() && !editor.is_dirty(),
         "Save adoption lost replacement identity");
    write(root / "reviewed.obj", object.raw_bytes());
    const auto exported = export_project(saved.snapshot, *image, root / "package");
    need(!exported.blocked && exported.exported == 1, "Version2 scalar replacement cannot export");
    bool source = false;
    for (const auto& table : editor.draft().extra_tables())
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows)
                source |= !row.empty() && row[0] == "compiler-review";
    need(source, "Replacement removed prior Source provenance");
}
void version_two_folded(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    auto expected = fixture.project;
    enable(expected);
    weak_decl(expected);
    weak_proj(expected, "expected-field", "call", "emission", "caller-a-copy");
    testing::DiffRoutingFixture::reverify(expected, *image);
    const auto object = d::parse_coff(emit_coff(prepare_unit_export(expected, "unit-a", *image).plan).bytes);
    const auto base_symbol = definition(object, "_caller-a");
    for (const auto* variant : {"occurrence", "member", "inherited"}) {
        auto p = fixture.project;
        enable(p);
        const bool member = std::string_view(variant) == "member";
        const bool inherited = std::string_view(variant) == "inherited";
        ordinary(p, member || inherited ? "member" : "emission", member || inherited ? "caller-a" : "caller-a-copy");
        testing::DiffRoutingFixture::reverify(p, *image);
        const auto project = root / (std::string(variant) + "-project");
        save_project_new(p, project);
        detail::RevisionEditor editor(load_project_snapshot(project));
        const auto before = editor.draft();
        d::WeakRepairRequest selected{"caller-a-copy",
                                      "unit-a",
                                      "call",
                                      "target-a",
                                      base_symbol,
                                      1,
                                      member ? std::optional{FoldSourceContext::Member} : std::nullopt};
        if (!member && !inherited) {
            auto broad = selected;
            broad.context = FoldSourceContext::Member;
            refuses([&] { d::prepare_weak_repair(before, image, object, broad); }, "already has an override");
            need(!editor.can_undo(), "Refused member replacement changed history");
        }
        const auto review = d::prepare_weak_repair(before, image, object, selected);
        const auto& s = review.summary();
        need(s.changed && bool(s.replaced_ordinary) == !inherited && s.effects.size() == (member ? 2 : 1),
             "Scoped replacement did not capture its full inherited context roster");
        for (const auto& effect : s.effects) {
            need(effect.before_intent && effect.after_intent && effect.before_intent_problem.empty() &&
                     effect.after_intent_problem.empty(),
                 "Scoped replacement lost exact effective intent");
            need(effect.before_intent->kind == detail::ReferenceIntentKind::LogicalMember &&
                     effect.after_intent->kind == detail::ReferenceIntentKind::Weak &&
                     effect.before_intent->original_destination == effect.after_intent->original_destination,
                 "Ordinary replacement changed original destination or collapsed its weak contract");
        }
        if (member) {
            need(s.effects.front().future_default && s.effects.front().before.ordinary_override == "ordinary" &&
                     s.effects.front().after.projection == s.projection && s.effects.front().effective_decision_changes,
                 "Member replacement omitted future inheritance");
            need(s.effects.back().active && s.effects.back().source == "caller-a-copy" &&
                     s.effects.back().effective_decision_changes,
                 "Member replacement omitted its existing occurrence");
        } else {
            need(s.effects[0].before.ordinary_override == "ordinary" && s.effects[0].after.projection == s.projection &&
                     s.effects[0].before.decision_context ==
                         (inherited ? FoldSourceContext::Member : FoldSourceContext::Emission),
                 "Occurrence replacement lost exact ordinary origin");
        }
        need(d::apply_weak_repair(editor, review, image, object), "Scoped version2 replacement failed");
        const auto model = weak_externals(editor.draft());
        need(model.ordinary_overrides.size() == (inherited ? 1 : 0) && editor.undo_labels().size() == 1,
             "Scoped replacement deleted independent ordinary evidence");
        Listing listing(editor.draft(), image.get());
        const auto input =
            d::project_symbol_input(editor.draft(), *image, listing, "caller-a-copy", {}, nullptr, true, "unit-a");
        need(d::compare(input, d::read_symbol(object, base_symbol)).strict_percent == 100,
             "Version2 reviewed expression differs from actual captured weak record");
        for (const auto& group : editor.draft().fold_groups())
            need(!group.verification_digest.empty() &&
                     group.verification_digest == fold_dependency_digest(editor.draft(), group.id),
                 "Version2 replacement left a stale fold proof");
        need(editor.undo() && !editor.is_dirty() && editor.redo(),
             "Scoped replacement was not reversible in one group");
        auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save scoped ordinary replacement"));
        editor.mark_saved(saved.snapshot);
        write(root / (std::string(variant) + ".obj"), object.raw_bytes());
        const auto exported = export_project(saved.snapshot, *image, root / (std::string(variant) + "-package"));
        need(!exported.blocked && exported.exported == 2, "Scoped version2 replacement cannot export");
    }
    // Shared declaration checking must respect ordinary suppression, even when
    // the hidden weak default names a different logical member at the same RVA.
    auto shared = fixture.project;
    enable(shared);
    weak_decl(shared);
    weak_proj(shared, "default", "call", "member", "caller-a");
    weak_proj(shared, "incoming-weak", "incoming-call", "canonical", "");
    ordinary(shared, "emission", "caller-a-copy");
    auto choice = std::ranges::find(shared.fold_choices, std::string("caller-a-route"), &FoldReferenceChoice::id);
    need(choice != shared.fold_choices.end(), "Missing suppressed default control");
    choice->target_member_id = "target-b";
    testing::DiffRoutingFixture::reverify(shared, *image);
    save_project_new(shared, root / "shared-project");
    auto changed = shared;
    auto& search_detail = changed.extra_tables.back().rows.front()[5];
    const auto at = search_detail.find("\"search\":2");
    need(at != std::string::npos, "Missing shared search");
    search_detail.replace(at, std::string("\"search\":2").size(), "\"search\":3");
    testing::DiffRoutingFixture::reverify(changed, *image);
    const auto search3 = d::parse_coff(emit_coff(prepare_unit_export(changed, "unit-a", *image).plan).bytes);
    detail::RevisionEditor editor(load_project_snapshot(root / "shared-project"));
    d::WeakRepairRequest incoming{"incoming", "unit-a", "incoming-call", "target-a", definition(search3, "_Incoming"),
                                  1,          {}};
    const auto review = d::prepare_weak_repair(editor.draft(), image, search3, incoming);
    need(review.summary().changes_declaration && review.summary().effects.size() == 3 &&
             std::ranges::count_if(review.summary().effects,
                                   [](const auto& e) { return e.effective_decision_changes; }) == 2,
         "Shared declaration review did not distinguish changed contracts from suppressed occurrences");
    const auto protected_effect =
        std::ranges::find(review.summary().effects, std::string("caller-a-copy"), &d::WeakDecisionEffect::source);
    need(protected_effect != review.summary().effects.end() && !protected_effect->effective_decision_changes &&
             protected_effect->after.ordinary_override == "ordinary",
         "Shared declaration update reopened an explicitly ordinary occurrence");
    need(d::apply_weak_repair(editor, review, image, search3),
         "Suppressed weak default blocked compatible shared update");
    const auto saved = commit_project_changes(editor.base(), editor.prepare_save("Save shared version2 contract"));
    editor.mark_saved(saved.snapshot);
    write(root / "shared.obj", search3.raw_bytes());
    need(!export_project(saved.snapshot, *image, root / "shared-package").blocked,
         "Shared version2 update cannot export");

    auto disabled = shared;
    std::erase_if(disabled.extra_tables.back().rows, [](const auto& row) { return row[1] == "weak-reference-v2"; });
    const auto disabled_choice =
        std::ranges::find(disabled.fold_choices, std::string("caller-a-route"), &FoldReferenceChoice::id);
    need(disabled_choice != disabled.fold_choices.end(), "Missing disabled logical choice");
    disabled_choice->target_member_id = "target-a";
    const auto occurrence = std::ranges::find(disabled.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    need(occurrence != disabled.fold_emissions.end(), "Missing disabled member occurrence");
    occurrence->enabled = false;
    occurrence->required = false;
    testing::DiffRoutingFixture::reverify(disabled, *image);
    save_project_new(disabled, root / "disabled-project");
    auto disabled_expected = disabled;
    auto& disabled_detail = disabled_expected.extra_tables.back().rows.front()[5];
    const auto disabled_at = disabled_detail.find("\"search\":2");
    need(disabled_at != std::string::npos, "Missing disabled search control");
    disabled_detail.replace(disabled_at, std::string("\"search\":2").size(), "\"search\":3");
    testing::DiffRoutingFixture::reverify(disabled_expected, *image);
    const auto disabled_object =
        d::parse_coff(emit_coff(prepare_unit_export(disabled_expected, "unit-a", *image).plan).bytes);
    detail::RevisionEditor disabled_editor(load_project_snapshot(root / "disabled-project"));
    auto disabled_request = incoming;
    disabled_request.base_symbol = definition(disabled_object, "_Incoming");
    const auto disabled_review =
        d::prepare_weak_repair(disabled_editor.draft(), image, disabled_object, disabled_request);
    const auto disabled_effect = std::ranges::find(disabled_review.summary().effects, std::string("caller-a-copy"),
                                                   &d::WeakDecisionEffect::source);
    need(disabled_review.summary().effects.size() == 3 && disabled_effect != disabled_review.summary().effects.end() &&
             !disabled_effect->active && disabled_effect->effective_decision_changes &&
             disabled_effect->before.search == 2 && disabled_effect->after.search == 3,
         "Shared contract review omitted disabled inheritance");
    need(d::apply_weak_repair(disabled_editor, disabled_review, image, disabled_object),
         "Disabled shared contract repair failed");
    const auto disabled_saved =
        commit_project_changes(disabled_editor.base(), disabled_editor.prepare_save("Save disabled context repair"));
    disabled_editor.mark_saved(disabled_saved.snapshot);
    write(root / "disabled.obj", disabled_object.raw_bytes());
    need(!export_project(disabled_saved.snapshot, *image, root / "disabled-package").blocked,
         "Disabled shared contract cannot export");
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
                            ("diffzilla-weak-repair-" +
                             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence directory must be new");
        scalar(root / "scalar");
        signed_expression(root / "signed");
        protected_storage(root / "protected-storage");
        proof_in_a_section_with_a_claim(root / "claim");
        data_view_proof(root / "data-view");
        folded(root / "folded");
        version_two_scalar(root / "version-two-scalar");
        version_two_folded(root / "version-two-folded");
        if (!retain)
            fs::remove_all(root);
        std::cout << "Reviewed weak repair: sealed evidence, atomic history, provenance, signed arithmetic and refusal "
                     "controls passed\n";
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
        {"signed_expression", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); signed_expression(root / "signed"); }},
        {"protected_storage", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); protected_storage(root / "protected-storage"); }},
        {"proof_in_a_section_with_a_claim", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); proof_in_a_section_with_a_claim(root / "claim"); }},
        {"data_view_proof", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); data_view_proof(root / "data-view"); }},
        {"folded", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); folded(root / "folded"); }},
        {"version_two_scalar", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); version_two_scalar(root / "version-two-scalar"); }},
        {"version_two_folded", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); version_two_folded(root / "version-two-folded"); }},
    });
}
