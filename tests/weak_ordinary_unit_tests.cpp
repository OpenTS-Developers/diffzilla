#include "../src/diff_project.hpp"
#include "diff_emission_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/weak.hpp"
#include <array>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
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
void write(const fs::path& path, std::span<const std::byte> bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
template <class F> void refuses(F action, std::string_view reason)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError& e) {
        need(std::string_view(e.what()).find(reason) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected refusal: " + std::string(reason));
}
void configure(Project& p, bool neutral = true)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    need(sources != p.extra_tables.end(), "Missing base source rows");
    sources->rows.push_back({"ordinary-source", "Synthetic reviewed ordinary field", sha256("ordinary field"), "16"});
    p.extra_tables.push_back(
        {"evidence/ordinary.csv",
         metadata_schema(MetadataKind::Evidence).header,
         {{"decl", "weak-external-v1", "target-a", "ordinary-source", "1",
           R"({"version":1,"unit_kind":"unit","unit":"unit-a","name":"_Weak","fallback_kind":"member","search":2})"},
          {"default", "weak-reference-v1", "call", "ordinary-source", "2",
           R"({"version":1,"declaration":"decl","context":"member","source":"caller-a","addend":0})"}}});
    if (neutral)
        p.extra_tables.back().rows.push_back(
            {"ordinary", "weak-reference-v2", "call", "ordinary-source", "3",
             R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"emission","source":"caller-a-copy"})"});
}
const ExportReferenceOrigin& origin(const PreparedModuleExport& prepared, std::string_view id)
{
    const auto at = std::ranges::find(prepared.reference_origins, id, &ExportReferenceOrigin::id);
    need(at != prepared.reference_origins.end(), "Missing prepared original reference");
    return *at;
}
const Relocation& field(const ExportPlan& plan, std::string_view id)
{
    const auto at = std::ranges::find(plan.relocations(), id, &Relocation::id);
    need(at != plan.relocations().end(), "Missing prepared field");
    return *at;
}
const Symbol& target(const ExportPlan& plan, const Relocation& field)
{
    const auto at = std::ranges::find(plan.symbols(), field.target_symbol_id, &Symbol::id);
    need(at != plan.symbols().end(), "Missing relocation target");
    return *at;
}
void compare_live(const fs::path& project, const PeImage& image, const PreparedModuleExport& prepared, bool ordinary,
                  bool weak_declaration = true)
{
    const auto view = load_project_read_view(project);
    Listing listing(view, &image);
    const auto input = d::project_symbol_input(view, image, listing, "caller-a-copy", {}, nullptr, true, "unit-a");
    const auto r = std::ranges::find(input.references, std::string("call"), &d::Reference::native_id);
    need(r != input.references.end(), "Missing live field");
    need(bool(r->weak_target) == !ordinary && r->native_ordinary_override == (ordinary ? "ordinary" : ""),
         "Live capture and effective decision disagree");
    if (ordinary)
        need(r->target_name == "_target-a" && r->addend == 0, "Ordinary override rewrote canonical/folded intent");
    const auto bytes = emit_coff(prepared.plan).bytes;
    const auto object = d::parse_coff(bytes);
    const auto definition = d::find_definition(object, "_caller-a");
    need(definition.has_value(), "Missing generated function");
    const auto comparison = d::compare(input, d::read_symbol(object, *definition));
    need(comparison.complete && comparison.strict_percent == 100, "Live preview differs from unit lowering");
    need(std::ranges::count_if(object.symbols(), [](const auto& s) { return s.weak.has_value(); }) ==
             (weak_declaration ? 1 : 0),
         "Occurrence override silently deleted or invented a unit weak declaration");
    need(view.work_stats().legacy_materializations == 0, "Live ordinary capture flattened the project");
}
void check_package(const fs::path& path, std::string_view unit, std::string_view symbol, std::string_view reference,
                   std::string_view ordinary, bool weak)
{
    const auto package = d::load_package(path);
    need(package.identity().weak_externals, "Package lost its weak tables");
    need(fs::is_regular_file(path / "weak-ordinary-overrides-v2.csv"), "Weak package lost its ordinary-override table");
    const auto& selected = package.select(unit, symbol, true);
    const auto input = package.input(selected);
    const auto field = std::ranges::find(input.references, std::string(reference), &d::Reference::native_id);
    need(field != input.references.end() && field->native_ordinary_override == ordinary &&
             bool(field->weak_target) == weak,
         "Package capture lost or confused its effective ordinary/weak decision");
    const auto base = package.read_base(selected, package.object(unit), selected.object_index);
    need(std::ranges::none_of(base.references, [](const auto& r) { return !r.native_ordinary_override.empty(); }),
         "Reviewed mapping provenance was attributed to the raw rebuilt input");
    const auto compared = d::compare(input, base);
    need(compared.complete && compared.strict_percent == 100 && compared.code_only_percent == 100,
         "Package restore and raw-object comparison disagree");
}
void workflow(const fs::path& root)
{
    testing::DiffRoutingFixture fixture(root);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    configure(p);
    testing::DiffRoutingFixture::reverify(p, image);
    const auto project = root / "ordinary-project";
    save_project_new(p, project);
    const auto saved = load_project_snapshot(project);
    need(saved.project().required_features.at("weak-externals") == 1, "Saved header lost the weak feature");
    const auto model = weak_externals(saved.project());
    need(model.ordinary_overrides.size() == 1 && model.projections.size() == 1,
         "Saved model lost explicit ordinary intent");
    const auto prepared = prepare_unit_export(saved.project(), "unit-a", image);
    const auto& reference = field(prepared.plan, "copy:caller-a-copy:call");
    const auto& symbol = target(prepared.plan, reference);
    need(symbol.name == "_target-a" && !std::holds_alternative<WeakUndefinedSymbol>(symbol.location),
         "Ordinary occurrence still references the inherited weak primary");
    const auto& proof = origin(prepared, reference.id);
    need(proof.ordinary_override_id == "ordinary" && proof.weak_projection_id.empty() &&
             proof.weak_declaration_id.empty() && proof.original_destination == Rva{0x1020} &&
             proof.original_addend == 0 && proof.target_member_id == "target-a",
         "Ordinary reference origin lost canonical intent or mixed expression kinds");
    write(root / "ordinary.obj", emit_coff(prepared.plan).bytes);
    compare_live(project, image, prepared, true);
    const auto ordinary_package = root / "ordinary-package";
    const auto published = export_project(saved, image, ordinary_package);
    need(published.exported == 2 && !published.blocked, "Ordinary package publication was blocked");
    check_package(ordinary_package, "unit-a", "emission:caller-a-copy", "call", "ordinary", false);

    auto weak = fixture.project;
    configure(weak, false);
    testing::DiffRoutingFixture::reverify(weak, image);
    save_project_new(weak, root / "weak-project");
    // Keep the old-reader positive control separate from the upgrade/history test.
    save_project_new(weak, root / "v1-project");
    export_project(load_project_snapshot(root / "v1-project"), image, root / "v1-package");
    check_package(root / "v1-package", "unit-a", "emission:caller-a-copy", "call", "", true);
    const auto original_context = d::load_package(ordinary_package);
    const auto compiled_weak_context = d::load_package(root / "v1-package");
    const auto& ordinary_source = original_context.select("unit-a", "emission:caller-a-copy", true);
    const auto& weak_source = compiled_weak_context.select("unit-a", "emission:caller-a-copy", true);
    const auto still_weak =
        original_context.read_base(ordinary_source, compiled_weak_context.object("unit-a"), weak_source.object_index);
    const auto disagreement = d::compare(original_context.input(ordinary_source), still_weak);
    need(disagreement.strict_percent < 100 && disagreement.code_only_percent < 100,
         "Explicit ordinary intent excused a compiled conditional weak reference");

    auto weak_occurrence = p;
    weak_occurrence.extra_tables.back().rows[1][5] =
        R"({"version":1,"declaration":"decl","context":"emission","source":"caller-a-copy","addend":0})";
    weak_occurrence.extra_tables.back().rows[2][5] =
        R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"member","source":"caller-a"})";
    testing::DiffRoutingFixture::reverify(weak_occurrence, image);
    save_project_new(weak_occurrence, root / "weak-occurrence-project");
    export_project(load_project_snapshot(root / "weak-occurrence-project"), image, root / "weak-occurrence-package");
    check_package(root / "weak-occurrence-package", "unit-a", "emission:caller-a-copy", "call", "", true);

    auto disabled = p;
    const auto disabled_emission =
        std::ranges::find(disabled.fold_emissions, std::string("caller-a-copy"), &FoldEmission::id);
    need(disabled_emission != disabled.fold_emissions.end(), "Missing disabled-override control");
    disabled_emission->enabled = false;
    disabled_emission->required = false;
    testing::DiffRoutingFixture::reverify(disabled, image);
    save_project_new(disabled, root / "disabled-project");
    export_project(load_project_snapshot(root / "disabled-project"), image, root / "disabled-package");
    const auto disabled_package = d::load_package(root / "disabled-package");
    need(disabled_package.identity().weak_externals &&
             fs::is_regular_file(root / "disabled-package/weak-ordinary-overrides-v2.csv"),
         "Disabled ordinary knowledge silently downgraded the package");
    auto inherited = prepare_unit_export(weak, "unit-a", image);
    need(target(inherited.plan, field(inherited.plan, "copy:caller-a-copy:call")).name == "_Weak",
         "Removing an occurrence decision did not restore member inheritance");
    write(root / "weak.obj", emit_coff(inherited.plan).bytes);
    compare_live(root / "weak-project", image, inherited, false);

    auto neutral = p;
    std::erase_if(neutral.extra_tables.back().rows, [](const auto& row) { return row[1] != "weak-reference-v2"; });
    neutral.extra_tables.back().rows.push_back(
        {"ordinary-branch", "weak-reference-v2", "jump", "ordinary-source", "4",
         R"({"version":2,"expression":"ordinary","unit_kind":"unit","unit":"unit-a","context":"emission","source":"branch-a-copy"})"});
    testing::DiffRoutingFixture::reverify(neutral, image);
    save_project_new(neutral, root / "neutral-project");
    auto plain = prepare_unit_export(neutral, "unit-a", image);
    write(root / "neutral.obj", emit_coff(plain.plan).bytes);
    compare_live(root / "neutral-project", image, plain, true, false);
    const auto& branch = field(plain.plan, "copy:branch-a-copy:jump");
    need(branch.target_symbol_id.empty() && branch.target_section_id == "emission:branch-a-copy" && branch.addend == 5,
         "Ordinary copied branch lost its section-relative target");
    export_project(load_project_snapshot(root / "neutral-project"), image, root / "neutral-package");
    check_package(root / "neutral-package", "unit-a", "emission:caller-a-copy", "call", "ordinary", false);
    check_package(root / "neutral-package", "unit-a", "emission:branch-a-copy", "jump", "ordinary-branch", false);

    // A generic native operation adds the ordinary record atomically and Undo
    // restores the exact previous proof state. No image-backed proof is claimed
    // by this low-level metadata edit; export needs the normal re-verification.
    ProjectEditor editor(load_project_snapshot(root / "weak-project"));
    const auto original = editor.draft().references;
    MetadataOperation operation{MetadataKind::Evidence,
                                "ordinary",
                                EditMode::Add,
                                {{"kind", "weak-reference-v2"},
                                 {"entity", "call"},
                                 {"source", "ordinary-source"},
                                 {"record", "3"},
                                 {"detail", p.extra_tables.back().rows.back()[5]}}};
    const auto outcome = apply_operations(editor, std::vector<Operation>{operation}, "Review ordinary occurrence");
    need(outcome.changed && editor.draft().required_features.at("weak-externals") == 1 &&
             weak_externals(editor.draft()).ordinary_overrides.size() == 1,
         "Operation did not add the ordinary record atomically");
    need(editor.undo() && !editor.is_dirty() && editor.draft().required_features.at("weak-externals") == 1,
         "Undo did not restore the feature/proofs");
    need(editor.redo() && weak_externals(editor.draft()).ordinary_overrides.size() == 1, "Redo lost the ordinary record");
    const auto saved_edit = commit_project_changes(editor.base(), editor.prepare_save("Save ordinary occurrence"));
    need(saved_edit.snapshot.project().references.size() == original.size(),
         "Ordinary save changed canonical references");
    const auto before_it = std::ranges::find(original, std::string("call"), &ProjectReference::id);
    const auto& saved_refs = saved_edit.snapshot.project().references;
    const auto after_it = std::ranges::find(saved_refs, std::string("call"), &ProjectReference::id);
    need(before_it != original.end() && after_it != saved_refs.end(), "Stored canonical call disappeared");
    const auto& before = *before_it;
    const auto& after = *after_it;
    need(before.target_id == after.target_id && before.addend == after.addend &&
             before.observed_target == after.observed_target && before.state == after.state,
         "Ordinary storage changed the canonical decision");
}
void absolute_zero(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture fixture(root, true);
    const auto original_image = load_pe(fixture.image_path);
    const auto bytes = original_image.bytes();
    std::vector<std::byte> data(bytes.begin(), bytes.end());
    const std::array<std::byte, 7> body{std::byte{0x64}, std::byte{0xa1}, std::byte{0},   std::byte{0},
                                        std::byte{0},    std::byte{0},    std::byte{0xc3}};
    std::copy(body.begin(), body.end(), data.begin() + 0x200);
    const auto image = parse_pe(data);
    write(fixture.image_path, data);
    auto p = fixture.project;
    p.schema_version = 3;
    p.required_features = {{"absolute-references", 1}, {"weak-externals", 1}};
    p.image.sha256 = image.sha256();
    p.contributions.front().size = 7;
    p.symbols.front().size = 7;
    auto ref = std::ranges::find(p.references, std::string("field"), &ProjectReference::id);
    auto symbol = std::ranges::find(p.symbols, std::string("external"), &ProjectSymbol::id);
    need(ref != p.references.end() && symbol != p.symbols.end(), "Missing ABS-zero fixture");
    ref->source = Rva{0x1002};
    ref->observed_target.reset();
    ref->observed_absolute_value = 0;
    symbol->rva.reset();
    symbol->absolute_value = 0;
    symbol->name = "__except_list";
    p.extra_tables = {
        {"sources.csv",
         metadata_schema(MetadataKind::Source).header,
         {{"ordinary-source", "Synthetic original byte field", image.sha256(), std::to_string(data.size())}}},
        {"evidence/ordinary.csv",
         metadata_schema(MetadataKind::Evidence).header,
         {{"ordinary", "weak-reference-v2", "field", "ordinary-source", std::to_string(0x202 + 1),
           R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"}}}};
    const auto project = root / "ordinary-project";
    save_project_new(p, project);
    const auto prepared = prepare_unit_export(p, "unit", image);
    const auto artifact = emit_coff(prepared.plan);
    write(root / "absolute.obj", artifact.bytes);
    const auto view = load_project_read_view(project);
    Listing listing(view, &image);
    const auto input = d::project_symbol_input(view, image, listing, "entry");
    need(input.references.size() == 1 && input.references[0].native_ordinary_override == "ordinary" &&
             !input.references[0].weak_target && !input.references[0].target_address &&
             input.references[0].target_absolute_value == 0u && input.references[0].target_name == "__except_list",
         "Ordinary ABS zero was converted into a weak/image identity");
    export_project(load_project_snapshot(project), image, root / "ordinary-package");
    check_package(root / "ordinary-package", "unit", "entry", "field", "ordinary", false);
    const auto object = d::parse_coff(artifact.bytes);
    const auto entry = d::find_definition(object, "Entry");
    need(entry.has_value(), "Missing ABS-zero generated function");
    auto base = d::read_symbol(object, *entry);
    need(base.references.size() == 1 && base.references[0].coff_target_location == d::Location::Undefined &&
             !base.references[0].target_absolute_value,
         "CRT-owned absolute symbol must remain an ordinary undefined external in exported objects");
    d::resolve_reference_addresses(base, view);
    need(base.references[0].target_absolute_value == 0u &&
             base.references[0].coff_target_location == d::Location::Undefined,
         "Selected mapping did not resolve the CRT external without inventing an ABS definition");
    const auto result = d::compare(input, base);
    need(result.complete && result.strict_percent == 100,
         "FS:[0] ordinary intent differs from CRT external relocation");

    // The CRT supplies an actual ABS definition. Capture it separately rather
    // than changing the native writer's undefined-external contract.
    const auto fixed = std::ranges::find(object.symbols(), std::string("__except_list"), &d::Symbol::name);
    need(fixed != object.symbols().end(), "Missing CRT external raw primary");
    auto absolute_bytes = artifact.bytes;
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<std::uint32_t>(absolute_bytes.at(8 + n)) << (8 * n);
    const auto at = std::size_t(table) + std::size_t(fixed->raw_index) * 18;
    absolute_bytes.at(at + 12) = absolute_bytes.at(at + 13) = std::byte{0xff};
    write(root / "absolute-definition.obj", absolute_bytes);
    const auto absolute_object = d::parse_coff(absolute_bytes);
    const auto absolute_entry = d::find_definition(absolute_object, "Entry");
    need(absolute_entry.has_value(), "Missing actual ABS fixture function");
    auto proven = d::read_symbol(absolute_object, *absolute_entry);
    d::resolve_reference_addresses(proven, view);
    need(proven.references.size() == 1 && proven.references[0].target_absolute_value == 0u &&
             proven.references[0].coff_target_location == d::Location::Absolute && !proven.references[0].target_address,
         "Intrinsic ABS-zero evidence was replaced with an image or missing value");
    const auto proven_result = d::compare(input, proven);
    need(proven_result.complete && proven_result.strict_percent == 100,
         "Ordinary ABS-zero intent differs from actual CRT-style ABS evidence");
    absolute_bytes.at(at + 8) = std::byte{4};
    const auto wrong_absolute = d::parse_coff(absolute_bytes);
    const auto wrong_entry = d::find_definition(wrong_absolute, "Entry");
    need(wrong_entry.has_value(), "Missing conflicting ABS fixture function");
    auto conflict = d::read_symbol(wrong_absolute, *wrong_entry);
    d::resolve_reference_addresses(conflict, view);
    need(conflict.references[0].target_absolute_value == 4u,
         "Mapping lookup overwrote contradictory intrinsic ABS bits");
    const auto conflict_result = d::compare(input, conflict);
    need(conflict_result.strict_percent < 100 && conflict_result.code_only_percent < 100,
         "Ordinary intent excused contradictory fixed-value evidence");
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
        if (argc == 3 && std::string_view(argv[1]) == "--check-package") {
            const auto package = d::load_package(fs::path(argv[2]));
            need(package.identity().weak_externals, "Expected a weak-aware package");
            return 0;
        }
        const bool keep = argc == 3 && std::string_view(argv[1]) == "--work-dir";
        need(argc == 1 || keep, "Expected --work-dir NEW_DIRECTORY or --check-package PACKAGE");
        root = keep ? fs::absolute(argv[2])
                    : fs::temp_directory_path() /
                          ("diffzilla-ordinary-unit-" +
                           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Evidence root must be new");
        workflow(root);
        absolute_zero(root / "absolute");
        if (!keep)
            fs::remove_all(root);
        std::cout << "Ordinary unit/live controls: inheritance, unused declarations, origins, storage/history and "
                     "FS:[0] passed\n";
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
        {"workflow", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); workflow(root); }},
        {"absolute_zero", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); absolute_zero(root / "absolute"); }},
    });
}
