#include "../src/diff_project_weak.hpp"
#include "../src/diff_weak_declaration_repair.hpp"
#include "../src/diff_weak_validation.hpp"
#include "../src/project_read_access.hpp"
#include "../src/revision_editor.hpp"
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
template <class F> void refuses(F action, std::string_view why)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(why) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(why));
}
void write(const fs::path& path, std::span<const std::byte> data)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}
std::size_t primary(const d::Object& object)
{
    const auto at = std::ranges::find_if(object.symbols(), [](const auto& s) { return s.weak.has_value(); });
    need(at != object.symbols().end(), "Missing captured weak primary");
    return static_cast<std::size_t>(at - object.symbols().begin());
}
d::Object compiled(std::string fallback = "_External", std::string name = "_Unused", unsigned search = 2)
{
    std::vector<Symbol> symbols{
        {"fallback", std::move(fallback), SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
        {"weak",
         std::move(name),
         SymbolBinding::External,
         SymbolKind::Data,
         WeakUndefinedSymbol{"fallback", search},
         {}}};
    return d::parse_coff(emit_coff(ExportPlan({}, std::move(symbols), {})).bytes);
}
d::WeakDeclarationRepairRequest request(const d::Object& object, std::string declaration = {},
                                        std::string fallback = "external", std::string unit = "unit")
{
    return {std::move(unit), std::move(declaration), std::move(fallback), primary(object)};
}
void enable(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables.push_back(
        {"sources.csv",
         metadata_schema(MetadataKind::Source).header,
         {{"review-source", "Synthetic declaration contracts", sha256("Declaration contracts"), "8"}}});
    p.extra_tables.push_back({"evidence/declarations.csv", metadata_schema(MetadataKind::Evidence).header, {}});
}
void declaration(Project& p, std::string fallback = "external", std::string unit = "unit", bool member = false)
{
    p.extra_tables.back().rows.push_back({"decl", "weak-external-v1", fallback, "review-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"" + std::string(member ? "unit" : "module") +
                                              "\",\"unit\":\"" + unit + "\",\"name\":\"_Weak\",\"fallback_kind\":\"" +
                                              std::string(member ? "member" : "symbol") + "\",\"search\":2}"});
}
void projection(Project& p, std::string ref = "field", std::string context = "canonical", std::string source = "")
{
    p.extra_tables.back().rows.push_back({"projection", "weak-reference-v1", ref, "review-source", "2",
                                          "{\"version\":1,\"declaration\":\"decl\",\"context\":\"" + context +
                                              "\",\"source\":\"" + source + "\",\"addend\":0}"});
}
template <class Rows> const auto& exact(const Rows& rows, std::string_view id)
{
    const auto at = std::ranges::find(rows, id, [](const auto& r) { return std::string_view(r.id); });
    need(at != rows.end(), "Missing exact fixture identity");
    return *at;
}
void unchanged_fields(const ProjectReadView& before, const ProjectReadView& after)
{
    need(before.references().size() == after.references().size(), "Canonical field roster changed");
    for (const auto& r : before.references()) {
        const auto& next = exact(after.references(), r.id);
        need(r.target_id == next.target_id && r.addend == next.addend && r.source == next.source &&
                 r.kind == next.kind && r.observed_target == next.observed_target &&
                 r.observed_absolute_value == next.observed_absolute_value && r.state == next.state &&
                 r.contribution_id == next.contribution_id && r.provenance == next.provenance && r.file == next.file &&
                 r.line == next.line,
             "Canonical field intent or observation changed");
    }
    const auto a = weak_externals(before), b = weak_externals(after);
    need(a.projections.size() == b.projections.size(), "Projection roster changed");
    for (const auto& p : a.projections) {
        const auto& q = exact(b.projections, p.id);
        need(p.reference_id == q.reference_id && p.declaration_id == q.declaration_id && p.context == q.context &&
                 p.source_id == q.source_id && p.addend == q.addend && p.provenance == q.provenance,
             "Projection expression changed");
    }
    need(before.fold_choices().size() == after.fold_choices().size(), "Logical choice roster changed");
    for (const auto& c : before.fold_choices()) {
        const auto& q = exact(after.fold_choices(), c.id);
        need(c.reference_id == q.reference_id && c.source_id == q.source_id && c.context == q.context &&
                 c.target_member_id == q.target_member_id && c.provenance == q.provenance,
             "Logical target choice changed");
    }
}
void save(detail::RevisionEditor& editor)
{
    auto result = commit_project_changes(editor.base(), editor.prepare_save("Save reviewed declaration"));
    editor.mark_saved(result.snapshot);
    need(!editor.is_dirty(), "Save did not adopt revision");
}
void unused(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto p = fixture.project;
    p.contributions.clear();
    p.references.clear();
    std::erase_if(p.symbols, [](const auto& s) { return s.id == "entry"; });
    const auto project = root / "unused-project";
    save_project_new(p, project);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    detail::RevisionEditor editor(load_project_snapshot(project));
    const auto before = editor.draft();
    const auto object = compiled();
    need(object.sections().empty(), "Unused fixture unexpectedly has a function");
    auto review = d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object));
    need(!editor.is_dirty() && !editor.can_undo(), "Preparation changed live state");
    const auto id = review.summary().after.id;
    need(review.summary().changed && review.summary().adds_project_feature && review.summary().fields.empty() &&
             review.summary().effects.empty() && review.summary().affected_projections == 0 && !id.empty(),
         "Unused declaration required a reference or function");
    need(d::apply_weak_declaration_repair(editor, review, image, object), "Unused declaration was not applied");
    need(editor.draft().schema_version() == 3 && editor.undo_labels().size() == 1 &&
             editor.draft().required_features().at("weak-externals") == 1,
         "Creation was not one feature-upgrade group");
    unchanged_fields(before, editor.draft());
    const auto noop = d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object, id));
    need(!noop.summary().changed && !d::apply_weak_declaration_repair(editor, noop, image, object) &&
             editor.undo_labels().size() == 1,
         "No-op churned source evidence/history");
    auto timestamp = std::vector<std::byte>(object.raw_bytes().begin(), object.raw_bytes().end());
    timestamp.at(4) = std::byte{1};
    const auto equivalent = d::parse_coff(timestamp);
    const auto equivalent_review =
        d::prepare_weak_declaration_repair(editor.draft(), image, equivalent, request(equivalent, id));
    need(!equivalent_review.summary().changed, "Same contract with a different COFF timestamp churned provenance");
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object)); },
            "already exists");
    need(editor.undo() && !editor.is_dirty() && weak_externals(editor.draft()).declarations.empty(),
         "Undo did not restore missing feature and declaration");
    need(editor.redo() && weak_externals(editor.draft()).declarations.size() == 1, "Redo lost unused declaration");
    save(editor);
    write(root / "unused.obj", object.raw_bytes());
    need(export_module(editor.base(), *image, "unit", root / "unused-package").exported == 1,
         "Unused declaration could not export independently");
    save_project_new(editor.draft().materialize(), root / "created-project");
    const auto update = compiled("_External", "_RenamedUnused", 3);
    const auto changed = d::prepare_weak_declaration_repair(editor.draft(), image, update, request(update, id));
    need(changed.summary().before && changed.summary().after.id == id && changed.summary().after.search == 3,
         "Update lost stable declaration identity");
    need(d::apply_weak_declaration_repair(editor, changed, image, update), "Unused update not applied");
    save(editor);
    write(root / "updated.obj", update.raw_bytes());
    need(export_module(editor.base(), *image, "unit", root / "updated-package").exported == 1,
         "Unused update cannot export");
    auto stale = d::prepare_weak_declaration_repair(editor.draft(), image, update, request(update, id));
    SymbolPatch patch;
    patch.display_name = "New label";
    need(
        editor.apply(std::vector<Operation>{SymbolOperation{"external", EditMode::Update, patch}}, "Edit during review")
            .changed,
        "Cannot prepare stale source");
    refuses([&] { d::apply_weak_declaration_repair(editor, stale, image, update); }, "revision is stale");
    need(editor.undo(), "Cannot undo stale-source control");
    const auto fresh = d::prepare_weak_declaration_repair(editor.draft(), image, update, request(update, id));
    refuses([&] { d::apply_weak_declaration_repair(editor, fresh, image, object); }, "image or object used for the review changed");
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), nullptr, object, request(object, id)); },
            "verified original image");
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object, "missing")); },
            "ID is missing");
    std::stop_source late_stop;
    NativeTaskControl late;
    late.stop_token = late_stop.get_token();
    late.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "weak-declaration-ready")
            late_stop.request_stop();
    };
    bool stopped = false;
    try {
        d::prepare_weak_declaration_repair(editor.draft(), image, update, request(update, id), &late);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && !editor.is_dirty(), "Final review cancellation changed saved state");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled;
    cancelled.stop_token = stop.get_token();
    try {
        d::prepare_weak_declaration_repair(editor.draft(), image, update, request(update, id), &cancelled);
        need(false, "Cancelled declaration review completed");
    } catch (const TaskCancelled&) {
    }
}
void used(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto p = fixture.project;
    enable(p);
    declaration(p);
    projection(p);
    p.symbols.push_back({"other", "_Other", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
    const auto project = root / "review-project";
    save_project_new(p, project);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    detail::RevisionEditor editor(load_project_snapshot(project));
    const auto before = editor.draft();
    const auto object = compiled("_External", "_Renamed", 3);
    const auto review = d::prepare_weak_declaration_repair(before, image, object, request(object, "decl"));
    need(review.summary().fields.size() == 1 && review.summary().fields[0].file_offset == 0x201 &&
             review.summary().fields[0].word == 0x402000 && review.summary().fields[0].destination == 0x2000 &&
             review.summary().effects.size() == 1 && review.summary().after.id == "decl",
         "Shared update omitted original field facts");
    need(d::apply_weak_declaration_repair(editor, review, image, object), "Used declaration update failed");
    unchanged_fields(before, editor.draft());
    need(editor.undo_labels().size() == 1, "Shared update split history");
    const auto shifted = compiled("_Other", "_Renamed", 3);
    refuses(
        [&] { d::prepare_weak_declaration_repair(editor.draft(), image, shifted, request(shifted, "decl", "other")); },
        "projected addend changes original destination");
    unchanged_fields(before, editor.draft());
    need(editor.undo_labels().size() == 1, "Refusal adjusted an addend");
    save(editor);
    write(root / "reviewed.obj", object.raw_bytes());
    need(export_module(editor.base(), *image, "unit", root / "package").exported == 1,
         "Shared declaration cannot export");
    need(editor.undo() && weak_externals(editor.draft()).declarations.front().name == "_Weak",
         "Update undo lost old contract");
    need(editor.redo() && weak_externals(editor.draft()).declarations.front().name == "_Renamed",
         "Update redo lost new contract");
    auto bytes = std::vector<std::byte>(image->bytes().begin(), image->bytes().end());
    bytes.at(0x201) = std::byte{4};
    auto bad_image = std::make_shared<const PeImage>(parse_pe(bytes));
    auto bad = p;
    bad.image.sha256 = bad_image->sha256();
    save_project_new(bad, root / "wrong-image-project");
    detail::RevisionEditor bad_editor(load_project_snapshot(root / "wrong-image-project"));
    refuses([&] { d::prepare_weak_declaration_repair(bad_editor.draft(), bad_image, object, request(object, "decl")); },
            "original field, observation and saved relocation decision disagree");
}
void raw_records(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    detail::RevisionEditor editor(load_project_snapshot(fixture.root));
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    const auto object = compiled();
    const auto capture = d::capture_weak_record(object, primary(object));
    auto raw = std::vector<std::byte>(object.raw_bytes().begin(), object.raw_bytes().end());
    raw.at(capture.primary_offset + 26) = std::byte{1};
    const auto reserved = d::parse_coff(raw);
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, reserved, request(reserved)); },
            "reserved bytes");
    const auto real = compiled("_External", "__real@3f800000");
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, real, request(real)); },
            "value-named weak primary");
    raw.assign(object.raw_bytes().begin(), object.raw_bytes().end());
    const auto read32 = [&](std::size_t at) {
        std::uint32_t v = 0;
        for (unsigned n = 0; n < 4; ++n)
            v |= std::to_integer<std::uint32_t>(raw.at(at + n)) << (8 * n);
        return v;
    };
    const auto table = read32(8), count = read32(12);
    const std::vector<std::byte> duplicate(raw.begin() + capture.primary_offset,
                                           raw.begin() + capture.primary_offset + 36);
    raw.insert(raw.begin() + table + count * 18, duplicate.begin(), duplicate.end());
    for (unsigned n = 0; n < 4; ++n)
        raw.at(12 + n) = std::byte(((count + 2) >> (8 * n)) & 255);
    const auto repeated = d::parse_coff(raw);
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, repeated, request(repeated)); },
            "duplicate raw weak");
    raw.assign(object.raw_bytes().begin(), object.raw_bytes().end());
    const auto fallback_at = table + object.symbols()[object.symbols()[primary(object)].weak->fallback].raw_index * 18;
    // Undefined value becomes common; native weak fallback requires ordinary undefined.
    raw.at(fallback_at + 8) = std::byte{4};
    const auto common = d::parse_coff(raw);
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, common, request(common)); }, "common");
    raw.assign(object.raw_bytes().begin(), object.raw_bytes().end());
    raw.at(fallback_at + 12) = raw.at(fallback_at + 13) = std::byte{0xff};
    const auto absolute = d::parse_coff(raw);
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, absolute, request(absolute)); }, "ABS");
    need(!editor.can_undo() && !editor.is_dirty(), "Malformed capture published metadata");
}
void folded(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffRoutingFixture fixture(root);
    auto p = fixture.project;
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables.push_back({"evidence/declarations.csv", metadata_schema(MetadataKind::Evidence).header, {}});
    // The routing fixture already supplies source:1.
    p.extra_tables.back().rows.push_back({"decl", "weak-external-v1", "target-a", "source", "1",
                                          "{\"version\":1,\"unit_kind\":\"unit\",\"unit\":\"unit-a\",\"name\":\"_"
                                          "Weak\",\"fallback_kind\":\"member\",\"search\":2}"});
    p.extra_tables.back().rows.push_back(
        {"projection", "weak-reference-v1", "call", "source", "1",
         "{\"version\":1,\"declaration\":\"decl\",\"context\":\"member\",\"source\":\"caller-a\",\"addend\":0}"});
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    testing::DiffRoutingFixture::reverify(p, *image);
    save_project_new(p, root / "review-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "review-project"));
    const auto before = editor.draft();
    const auto object = compiled("_target-a", "_Weak", 3);
    const auto review =
        d::prepare_weak_declaration_repair(before, image, object, request(object, "decl", "target-a", "unit-a"));
    need(review.summary().effects.size() >= 2 && review.summary().affected_projections == 1 &&
             review.summary().fields.size() == 1,
         "Member declaration update omitted future/default or active scope");
    need(std::ranges::any_of(review.summary().effects, [](const auto& e) { return e.future_default; }),
         "Future inheritance missing from declaration review");
    need(d::apply_weak_declaration_repair(editor, review, image, object), "Folded declaration update refused");
    unchanged_fields(before, editor.draft());
    const auto other = compiled("_target-b", "_Weak", 3);
    refuses(
        [&] {
            d::prepare_weak_declaration_repair(editor.draft(), image, other,
                                               request(other, "decl", "target-b", "unit-a"));
        },
        "folded target choice");
    save(editor);
    write(root / "reviewed.obj", object.raw_bytes());
    need(export_project(editor.base(), *image, root / "package").exported == 2, "Shared member update cannot export");
    // New unused weak name conflicts with an ordinary external logical target in this unit.
    const auto colliding = compiled("_target-a", "_target-b", 3);
    refuses(
        [&] {
            d::prepare_weak_declaration_repair(editor.draft(), image, colliding,
                                               request(colliding, {}, "target-a", "unit-a"));
        },
        "reference that is not weak collides");
}
void collisions(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto p = fixture.project;
    p.symbols[1].name = "_Unused";
    p.symbols.push_back({"fallback", "_Fallback", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    save_project_new(p, root / "collision-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "collision-project"));
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    const auto object = compiled("_Fallback");
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object, {}, "fallback")); },
            "reference that is not weak collides");
    need(!editor.can_undo(), "External name collision changed history");
}

void literal_fallbacks(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root);
    const auto original = load_pe(fixture.image_path);
    auto bytes = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    testing::put32(bytes, 0x400, 0x3f800000);
    const auto image = std::make_shared<const PeImage>(parse_pe(bytes));
    auto p = fixture.project;
    p.image.sha256 = image->sha256();
    const auto section = std::ranges::find_if(p.sections, [](const auto& s) { return s.start.value == 0x2000; });
    need(section != p.sections.end(), "Missing data image section");
    p.contributions.push_back({"literal-data", "unit", section->id, Rva{0x2000}, 4, SectionKind::ReadOnlyData, 4});
    p.symbols.push_back(
        {"literal", "__real@3f800000", {}, "literal-data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 4});
    save_project_new(p, root / "literal-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "literal-project"));
    const auto make = [&](bool wrong) {
        auto value = image->read(Rva{0x2000}, 4);
        if (wrong)
            value[3] = std::byte{0x40};
        Section data{"literal", ".rdata", Rva{0x2000}, 4, SectionKind::ReadOnlyData, InitializedData{value}};
        return d::parse_coff(emit_coff(ExportPlan({data},
                                                  {{"value",
                                                    "__real@3f800000",
                                                    SymbolBinding::External,
                                                    SymbolKind::Data,
                                                    DefinedSymbol{"literal", 0},
                                                    {}},
                                                   {"weak",
                                                    "_WeakFloat",
                                                    SymbolBinding::External,
                                                    SymbolKind::Data,
                                                    WeakUndefinedSymbol{"value", 2},
                                                    {}}},
                                                  {}))
                                 .bytes);
    };
    const auto correct = make(false);
    const auto review =
        d::prepare_weak_declaration_repair(editor.draft(), image, correct, request(correct, {}, "literal"));
    need(review.summary().changed, "Validated value-named fallback refused");
    const auto wrong = make(true);
    refuses([&] { d::prepare_weak_declaration_repair(editor.draft(), image, wrong, request(wrong, {}, "literal")); },
            "recorded compiler literal name does not match");
    auto small = p;
    exact(small.symbols, "literal"); // Ensure the negative control starts from the intended identity.
    auto at = std::ranges::find(small.symbols, std::string("literal"), &ProjectSymbol::id);
    need(at != small.symbols.end(), "Missing literal identity");
    at->size = 2;
    save_project_new(small, root / "short-project");
    detail::RevisionEditor short_editor(load_project_snapshot(root / "short-project"));
    refuses(
        [&] {
            d::prepare_weak_declaration_repair(short_editor.draft(), image, correct, request(correct, {}, "literal"));
        },
        "incompatible storage or extent");
    // A user name remains ordinary even when the actual payload happens to be floating point.
    auto named = p;
    auto normal = std::ranges::find(named.symbols, std::string("literal"), &ProjectSymbol::id);
    need(normal != named.symbols.end(), "Missing named scalar");
    normal->name = "_UserReal";
    save_project_new(named, root / "named-project");
    detail::RevisionEditor named_editor(load_project_snapshot(root / "named-project"));
    const auto user = compiled("_UserReal", "_WeakUserReal");
    need(d::prepare_weak_declaration_repair(named_editor.draft(), image, user, request(user, {}, "literal"))
             .summary()
             .changed,
         "User-given scalar name was forced through compiler-literal naming");
    need(!editor.is_dirty() && !editor.can_undo(), "Literal review/refusal mutated editor");
}
void unrelated_declaration(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture fixture(root, true);
    auto p = fixture.project;
    enable(p);
    p.symbols.push_back(
        {"bad-literal", "__real@3f800000", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    p.extra_tables.back().rows.push_back({"bad-decl", "weak-external-v1", "bad-literal", "review-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"_"
                                          "BadFloat\",\"fallback_kind\":\"symbol\",\"search\":2}"});
    save_project_new(p, root / "review-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "review-project"));
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    const auto object = compiled();
    need(d::prepare_weak_declaration_repair(editor.draft(), image, object, request(object)).summary().changed,
         "Unrelated unprovable declaration blocked selected-record review");
    Listing listing(editor.draft(), image.get());
    refuses([&] { d::ProjectWeakDeclarations::prepare(editor.draft()).unit("unit", *image, listing); },
            "compiler literal fallback name does not match original stored bytes");
}
void protected_storage(const fs::path& root)
{
    fs::create_directories(root);
    const auto image = std::make_shared<const PeImage>(parse_pe(testing::lifecycle_switch_bytes()));
    auto p = testing::lifecycle_proved_switch_project(*image);
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables.back().rows.push_back({"decl", "weak-external-v1", "function", "proof-source", "1",
                                          "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"module\",\"name\":\"_"
                                          "WeakSwitch\",\"fallback_kind\":\"symbol\",\"search\":2}"});
    p.extra_tables.back().rows.push_back(
        {"projection", "weak-reference-v1", "entry0", "proof-source", "1",
         "{\"version\":1,\"declaration\":\"decl\",\"context\":\"canonical\",\"source\":\"\",\"addend\":16}"});
    try {
        testing::reprove_switch_storage(p, *image);
    } catch (const ValidationError&) {
        // A refused proof keeps the old row; the repair must still refuse.
    }
    save_project_new(p, root / "review-project");
    detail::RevisionEditor editor(load_project_snapshot(root / "review-project"));
    const auto object = compiled("_switch", "_WeakSwitch", 3);
    refuses(
        [&] {
            d::prepare_weak_declaration_repair(editor.draft(), image, object,
                                               request(object, "decl", "function", "module"));
        },
        "function-owned storage field");
    need(!editor.can_undo() && !editor.is_dirty(), "Protected-storage refusal changed history");
}

void latent_contexts(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffRoutingFixture fixture(root);
    const auto image = std::make_shared<const PeImage>(load_pe(fixture.image_path));
    const auto old_object = compiled("_target-a", "_Weak", 3);
    const auto different = compiled("_target-b", "_Weak", 3);
    for (const bool disabled : {false, true}) {
        auto p = fixture.project;
        p.schema_version = 3;
        p.required_features["weak-externals"] = 1;
        p.extra_tables.push_back(
            {"evidence/declarations.csv",
             metadata_schema(MetadataKind::Evidence).header,
             {{"decl", "weak-external-v1", "target-a", "source", "1",
               R"({"version":1,"unit_kind":"unit","unit":"unit-a","name":"_Weak","fallback_kind":"member","search":2})"},
              {"projection", "weak-reference-v1", "call", "source", "1",
               R"({"version":1,"declaration":"decl","context":"member","source":"caller-a","addend":0})"}}});
        if (disabled) {
            auto emission = std::ranges::find(p.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
            need(emission != p.fold_emissions.end(), "Missing disabled-context fixture emission");
            emission->enabled = false;
            auto choice = std::ranges::find(p.fold_choices, std::string("caller-a-route"), &FoldReferenceChoice::id);
            need(choice != p.fold_choices.end(), "Missing future fixture choice");
            choice->target_member_id = "target-b";
            p.fold_choices.push_back({"disabled-route", "call", "unit-a", FoldSourceContext::Emission, "caller-a-copy",
                                      "target-a", "proof", "source:1"});
        } else {
            p.extra_tables.back().rows.push_back(
                {"ordinary", "weak-reference-v2", "call", "source", "1",
                 R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"emission","source":"caller-a-copy"})"});
        }
        testing::DiffRoutingFixture::reverify(p, *image);
        const auto path = root / (disabled ? "disabled-project" : "ordinary-protected-project");
        save_project_new(p, path);
        detail::RevisionEditor editor(load_project_snapshot(path));
        const auto before = editor.draft();
        const auto search = d::prepare_weak_declaration_repair(before, image, old_object,
                                                               request(old_object, "decl", "target-a", "unit-a"));
        need(search.summary().changed, "Search-only update rejected an unchanged protected latent target");
        if (disabled)
            need(std::ranges::any_of(search.summary().effects,
                                     [](const auto& e) { return !e.active && !e.future_default; }),
                 "Disabled occurrence missing from review");
        else
            need(std::ranges::any_of(search.summary().effects,
                                     [](const auto& e) { return !e.after.ordinary_override.empty(); }),
                 "Protected ordinary occurrence missing from review");
        refuses(
            [&] {
                d::prepare_weak_declaration_repair(before, image, different,
                                                   request(different, "decl", "target-b", "unit-a"));
            },
            "future or disabled folded target choice");
        need(!editor.can_undo() && !editor.is_dirty(), "Latent-context refusal published an update");
    }
}

} // namespace
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    // --work-dir NEW_DIRECTORY: every case writes its evidence there, as before, and the directory is kept.
    if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
        const fs::path root = fs::absolute(argv[2]);
        try {
            need(fs::create_directory(root), "Evidence directory must be new");
            unused(root / "unused");
            used(root / "used");
            raw_records(root / "raw");
            folded(root / "folded");
            collisions(root / "collisions");
            literal_fallbacks(root / "literals");
            unrelated_declaration(root / "unrelated");
            protected_storage(root / "protected");
            latent_contexts(root / "latent");
            return 0;
        } catch (const std::exception& e) {
            std::cerr << e.what() << "\nEvidence: " << root << "\n";
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"unused", [] { ::diffzilla::test::TempDir root; unused(root.path() / "unused"); }},
        {"used", [] { ::diffzilla::test::TempDir root; used(root.path() / "used"); }},
        {"raw_records", [] { ::diffzilla::test::TempDir root; raw_records(root.path() / "raw"); }},
        {"folded", [] { ::diffzilla::test::TempDir root; folded(root.path() / "folded"); }},
        {"collisions", [] { ::diffzilla::test::TempDir root; collisions(root.path() / "collisions"); }},
        {"literal_fallbacks", [] { ::diffzilla::test::TempDir root; literal_fallbacks(root.path() / "literals"); }},
        {"unrelated_declaration", [] { ::diffzilla::test::TempDir root; unrelated_declaration(root.path() / "unrelated"); }},
        {"protected_storage", [] { ::diffzilla::test::TempDir root; protected_storage(root.path() / "protected"); }},
        {"latent_contexts", [] { ::diffzilla::test::TempDir root; latent_contexts(root.path() / "latent"); }},
    });
}
