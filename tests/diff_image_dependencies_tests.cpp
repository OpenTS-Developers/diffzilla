#include "diff_image_mode.hpp"
#include "diff_image_dependencies.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "diff_latency_fixture.hpp"
#include <cmath>
#include <cstdlib>
#include "revision_editor.hpp"
#include "diffzilla/metadata.hpp"
#include "project_read_access.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#include <map>
#include "test_case.hpp"
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
using ::diffzilla::test::need;
d::ImageRevisionChanges change_set(const ProjectReadView& before, const ProjectReadView& after,
                                   std::size_t limit = 4096, const NativeTaskControl* control = nullptr)
{
    const auto a = before.work_stats().legacy_materializations, b = after.work_stats().legacy_materializations;
    auto result = d::image_revision_changes(before, after, limit, control);
    need(before.work_stats().legacy_materializations == a && after.work_stats().legacy_materializations == b,
         "Change-set capture materialized its source");
    return result;
}
void module_label_changes(const fs::path& root)
{
    testing::DiffFixture f(root);
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    const auto before = editor.draft();
    ModulePatch rename;
    rename.name = "Renamed";
    auto change = [&](std::vector<Operation> operations) {
        need(editor.apply(operations, "Change module").changed, "Fixture edit made no changes");
        auto result = change_set(before, editor.draft());
        editor.undo();
        return result;
    };
    const auto label = ModuleOperation{"unit", EditMode::Update, rename};
    const auto only = change({label});
    need(only.labels_only() && !only.global_observations_unchanged() && only.module_label_changes().size() == 1 &&
         only.module_label_changes().front() == "unit", "Module rename should change only the label");
    auto path = rename;
    path.object_path = "moved.obj";
    need(change({ModuleOperation{"unit", EditMode::Update, path}}).full(), "An object-path change needs a full comparison");
    auto origin = rename;
    origin.origin = ModuleOrigin::Library;
    need(change({ModuleOperation{"unit", EditMode::Update, origin}}).full(), "An origin change needs a full comparison");
    SymbolPatch symbol;
    symbol.name = "MovedEntry";
    need(change({label, SymbolOperation{"entry", EditMode::Update, symbol}}).full(),
         "A rename combined with a symbol change needs a full comparison");
}
std::optional<d::ImageInputDependencies> advance(const d::ImageInputDependencies& input,
                                                 const d::ImageRevisionChanges& changes,
                                                 const NativeTaskControl* control = nullptr)
{
    const auto source = input.source(), after = changes.after();
    const auto a = source.work_stats().legacy_materializations, b = after.work_stats().legacy_materializations;
    auto result = input.advance(changes, control);
    need(source.work_stats().legacy_materializations == a && after.work_stats().legacy_materializations == b,
         "Dependency advance materialized its source");
    return result;
}
struct Fixture {
    testing::DiffFixture fixture;
    PeImage image;
    std::unique_ptr<detail::RevisionEditor> editor;
    fs::path objects;
    explicit Fixture(const fs::path& root, bool annotated = false)
        : fixture(root, true), image(load_pe(fixture.image_path)), objects(root / "objects")
    {
        auto project = fixture.project;
        if (annotated) {
            // Annotation-only features keep typed reuse; their rows are compared below.
            project.schema_version = 3;
            project.required_features["library-modules"] = 1;
            project.required_features["grouped-section-names"] = 1;
        }
        project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
        project.contributions.push_back(
            {"other-code", "other", project.contributions.front().section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
        project.symbols.push_back({"other-function",
                                   "Other",
                                   {},
                                   "other-code",
                                   Rva{0x1010},
                                   SymbolBinding::External,
                                   SymbolKind::Function,
                                   6});
        const auto mapping = root / "two";
        save_project_new(project, mapping);
        editor = std::make_unique<detail::RevisionEditor>(load_project_snapshot(mapping));
        fs::create_directory(objects);
        fs::copy_file(fixture.object_path, objects / "unit.obj");
        const auto body = image.read(Rva{0x1010}, 6);
        const auto object = emit_coff(ExportPlan(
            {{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{body}}},
            {{"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
        testing::PdbDiffFixture::write(objects / "other.obj", object.bytes);
    }
    std::map<std::string, d::ImageInputUpdate> capture(std::size_t limit = 8 * 1024 * 1024)
    {
        std::map<std::string, d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_cache_bytes = 4 * 1024 * 1024;
        options.dependency_bytes = limit;
        options.input_ready = [&](auto update) {
            auto document = Json::parse(update.json);
            auto unit = document.at("inputs")[0].at("unit_id").get<std::string>();
            result.emplace(std::move(unit), std::move(update));
        };
        const auto materialized = editor->draft().work_stats().legacy_materializations;
        (void)d::image_mode_report(editor->draft(), image, options);
        need(editor->draft().work_stats().legacy_materializations == materialized,
             "Dependency input capture materialized the mapping");
        return result;
    }
    void apply(std::vector<Operation> operations)
    {
        need(editor->apply(operations, "Dependency fixture edit").changed, "Fixture edit was not applied");
    }
};
SymbolOperation rename(std::string id, std::string name)
{
    SymbolPatch p;
    p.name = std::move(name);
    return {std::move(id), EditMode::Update, std::move(p)};
}
void same_frozen(const d::ImageInputUpdate& a, const d::ImageInputUpdate& b)
{
    need(a.row_count == b.row_count, "Dependency proof lost rows");
    for (std::size_t n = 0; n < a.row_count; ++n) {
        auto x = a.details.find(n), y = b.details.find(n);
        need(bool(x) == bool(y), "Dependency proof changed detail availability");
        if (x)
            need(testing::diff_test::signature(x->target()) == testing::diff_test::signature(y->target()) &&
                     testing::diff_test::signature(x->base()) == testing::diff_test::signature(y->base()),
                 "Advanced dependency proof disagrees with fresh normalization");
    }
}
void names_and_refs(Fixture& f)
{
    auto before = f.editor->draft();
    auto inputs = f.capture();
    need(inputs.size() == 2 && inputs.at("unit").dependencies.known() && inputs.at("other").dependencies.known(),
         "Completed input dependency proof was unavailable");
    auto unchanged = change_set(before, before);
    need(!unchanged.full() && advance(inputs.at("unit").dependencies, unchanged).has_value(),
         "Unchanged source invalidated");
    f.apply({rename("external", "_MappedExternal")});
    auto delta = change_set(before, f.editor->draft());
    need(!delta.full() && delta.symbol_changes() == 1 && delta.reference_changes() == 0,
         "Name change did not stay typed");
    need(!advance(inputs.at("unit").dependencies, delta), "Referenced name change did not invalidate caller");
    auto quiet = advance(inputs.at("other").dependencies, delta);
    need(quiet.has_value(), "Unrelated unit was invalidated by referenced name change");
    same_frozen(inputs.at("other"), f.capture().at("other"));
    auto previous = f.editor->draft();
    f.apply({rename("entry", "RenamedEntry")});
    auto next = change_set(previous, f.editor->draft());
    need(advance(*quiet, next).has_value(), "Chained source advance discarded unrelated unit");
    need(!advance(inputs.at("other").dependencies, next), "Proof accepted changes from a different origin");
    need(f.editor->undo() && f.editor->undo(), "Name fixture Undo failed");

    before = f.editor->draft();
    inputs = f.capture();
    // A name newly entering a raw query changes pairing, even from another owner.
    f.apply({rename("other-function", "Entry")});
    delta = change_set(before, f.editor->draft());
    need(!advance(inputs.at("unit").dependencies, delta), "New same-name candidate was missed");
    need(!advance(inputs.at("other").dependencies, delta), "Changed selected definition was missed");
    need(f.editor->undo(), "Collision Undo failed");

    before = f.editor->draft();
    inputs = f.capture();
    RelocationPatch ref;
    ref.state = ReferenceState::Rejected;
    f.apply({RelocationOperation{"field", EditMode::Update, ref}});
    delta = change_set(before, f.editor->draft());
    need(!delta.full() && delta.reference_changes() == 1, "Reference change did not stay typed");
    need(!advance(inputs.at("unit").dependencies, delta) && advance(inputs.at("other").dependencies, delta),
         "Reference edit invalidated the wrong input");
    same_frozen(inputs.at("other"), f.capture().at("other"));
    need(f.editor->undo(), "Reference Undo failed");
}
void geometry_and_rows(Fixture& f)
{
    auto before = f.editor->draft();
    auto inputs = f.capture();
    ContributionPatch owner;
    owner.alignment = std::uint32_t(2);
    f.apply({ContributionOperation{"other-code", EditMode::Update, owner}});
    auto delta = change_set(before, f.editor->draft());
    need(!delta.full() && delta.owner_changes() == 1, "Owner change did not stay typed");
    need(advance(inputs.at("unit").dependencies, delta) && !advance(inputs.at("other").dependencies, delta),
         "Owner geometry invalidated unrelated input or missed its source");
    same_frozen(inputs.at("unit"), f.capture().at("unit"));
    need(f.editor->undo(), "Owner Undo failed");

    before = f.editor->draft();
    inputs = f.capture();
    SymbolPatch added;
    added.name = "Unrelated";
    added.contribution_id = "other-code";
    added.rva = Rva{0x1012};
    added.kind = SymbolKind::Data;
    added.binding = SymbolBinding::Local;
    f.apply({SymbolOperation{"added", EditMode::Add, added}});
    delta = change_set(before, f.editor->draft());
    need(!delta.full() && delta.symbol_changes() == 1, "Structural insertion did not use row edits");
    need(advance(inputs.at("unit").dependencies, delta) && !advance(inputs.at("other").dependencies, delta),
         "Inserted owner-local symbol did not invalidate the inferred/owned source");
    same_frozen(inputs.at("unit"), f.capture().at("unit"));
    const auto inserted = f.editor->draft();
    const auto inserted_inputs = f.capture();
    need(f.editor->undo(), "Insert Undo failed");
    delta = change_set(inserted, f.editor->draft());
    need(!delta.full() && advance(inserted_inputs.at("unit").dependencies, delta) &&
             !advance(inserted_inputs.at("other").dependencies, delta),
         "Deletion lost typed row dependencies");

    before = f.editor->draft();
    inputs = f.capture();
    auto preferences = f.editor->draft().diff_configuration().preferences();
    preferences.addend = false;
    f.editor->update_diff_configuration("New policy", with_diff_preferences({}, preferences));
    delta = change_set(before, f.editor->draft());
    need(delta.full() && !advance(inputs.at("unit").dependencies, delta) &&
             !advance(inputs.at("other").dependencies, delta),
         "Configuration change reused old comparison policy");
    need(f.editor->undo(), "Policy Undo failed");
}
void decision_scope(Fixture& f)
{
    auto before = f.editor->draft();
    const auto inputs = f.capture();
    need(f.editor->update_diff_configuration("Done", with_diff_unit_complete(before.diff_configuration(), "other", true)),
         "Completion fixture edit was not applied");
    auto delta = change_set(before, f.editor->draft());
    need(delta.global_observations_unchanged() && advance(inputs.at("unit").dependencies, delta) &&
             advance(inputs.at("other").dependencies, delta),
         "Completion toggled comparison dependencies");
    need(f.editor->undo(), "Completion Undo failed");
    before = f.editor->draft();
    const auto current = f.capture();
    need(f.editor->update_diff_configuration("Save pair", with_diff_pair(before.diff_configuration(), "other",
                                                                      "other-function", "Other")),
         "Pair fixture edit was not applied");
    delta = change_set(before, f.editor->draft());
    need(!delta.full() && !delta.global_observations_unchanged() &&
             advance(current.at("unit").dependencies, delta) && !advance(current.at("other").dependencies, delta),
         "Saved pair did not invalidate only its unit");
    need(f.editor->undo(), "Pair Undo failed");
    before = f.editor->draft();
    const auto unmasked = f.capture();
    DiffMask mask;
    mask.image_sha256 = f.image.sha256();
    mask.unit = "other";
    mask.symbol = "other-function";
    mask.size = 1;
    mask.note = "Fixture byte";
    need(f.editor->update_diff_configuration("List mask", with_diff_mask(before.diff_configuration(), mask)),
         "Mask fixture edit was not applied");
    delta = change_set(before, f.editor->draft());
    need(!delta.full() && !delta.global_observations_unchanged() &&
             advance(unmasked.at("unit").dependencies, delta) && !advance(unmasked.at("other").dependencies, delta),
         "Listed mask did not invalidate only its unit");
    need(f.editor->undo(), "Mask Undo failed");
}
// A rebuilt object that refers to a contribution by its anchor symbol depends on that contribution's geometry.
// Without the anchor, the same owner change leaves this input valid (geometry_and_rows checks that).
void anchor_names(Fixture& f)
{
    const auto file = f.objects / "unit.obj";
    const auto body = f.image.read(Rva{0x1000}, 6);
    const auto object = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
         {"anchor", "__diffzilla_anchor_other-code", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x1010}}, {}}},
        {{"field", "text", 1, RelocationKind::Dir32, "anchor", 0}}));
    testing::PdbDiffFixture::write(file, object.bytes);
    struct Restore {
        fs::path from, to;
        ~Restore() { fs::copy_file(from, to, fs::copy_options::overwrite_existing); }
    } restore{f.fixture.object_path, file};
    const auto before = f.editor->draft();
    auto inputs = f.capture();
    need(inputs.at("unit").dependencies.known(), "Anchored input dependency proof was unavailable");
    ContributionPatch owner;
    owner.alignment = std::uint32_t(2);
    f.apply({ContributionOperation{"other-code", EditMode::Update, owner}});
    const auto delta = change_set(before, f.editor->draft());
    need(!delta.full() && delta.owner_changes() == 1, "Owner change did not stay typed");
    need(!advance(inputs.at("unit").dependencies, delta), "A change of the contribution an anchor stands for was missed");
    need(f.editor->undo(), "Anchor owner Undo failed");
}
void raw_names(Fixture& f)
{
    const std::string original = "?Check@?A0x1234abcd@@YAXXZ", rebuilt = "?Check@?A0xABCD9876@@YAXXZ";
    f.apply({rename("other-function", original)});
    const auto file = f.objects / "shared.obj";
    const auto object = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{f.image.read(Rva{0x1010}, 6)}}},
        {{"function", rebuilt, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
    testing::PdbDiffFixture::write(file, object.bytes);
    struct Remove {
        fs::path path;
        ~Remove()
        {
            std::error_code ec;
            fs::remove(path, ec);
        }
    } remove{file};
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> update;
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { update = std::move(value); };
        (void)d::image_mode_report(f.editor->draft(), f.image, options);
        need(update && update->dependencies.known(), "Anonymous input proof unavailable");
        return std::move(*update);
    };
    auto input = capture();
    const auto before = f.editor->draft();
    f.apply({rename("entry", "?Check@?A0x98765432@@YAHXZ")});
    auto delta = change_set(before, f.editor->draft());
    need(advance(input.dependencies, delta).has_value(), "Different raw signature was treated as a matching name");
    same_frozen(input, capture());
    need(f.editor->undo(), "Raw signature Undo failed");
    f.apply({rename("entry", "?Check@?A0x98765432@@YAXXZ")});
    delta = change_set(before, f.editor->draft());
    need(!advance(input.dependencies, delta), "New anonymous-namespace pairing candidate was missed");
    need(f.editor->undo() && f.editor->undo(), "Anonymous fixture Undo failed");
}
void unresolved_address(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    auto bytes = read_binary(f.image_path);
    const std::vector<std::byte> body{std::byte{0xe8}, std::byte{0x0b}, std::byte{0},
                                      std::byte{0},    std::byte{0},    std::byte{0xc3}};
    std::copy(body.begin(), body.end(), bytes.begin() + 0x200);
    const auto image = parse_pe(bytes);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.contributions.push_back(
        {"callee-owner", "unit", project.contributions.front().section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
    const auto mapping = root / "observed-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto object = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
         {"target", "MissingCallee", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{Rva{}}, {}}},
        {{"call", "code", 1, RelocationKind::Rel32, "target", 0}}));
    const auto file = root / "call.obj";
    testing::PdbDiffFixture::write(file, object.bytes);
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { result = std::move(value); };
        (void)d::image_mode_report(editor.draft(), image, options);
        need(result && result->dependencies.known(), "Unresolved-call dependency proof unavailable");
        return std::move(*result);
    };
    auto input = capture();
    const auto before = editor.draft();
    SymbolPatch target;
    target.name = "ResolvedCallee";
    target.contribution_id = "callee-owner";
    target.rva = Rva{0x1010};
    target.kind = SymbolKind::Function;
    target.binding = SymbolBinding::External;
    target.size = std::uint64_t(6);
    need(editor.apply(std::vector<Operation>{SymbolOperation{"resolved", EditMode::Add, target}}, "Map observed call")
             .changed,
         "Observed target insertion failed");
    const auto changes = change_set(before, editor.draft());
    need(!changes.full() && !advance(input.dependencies, changes), "A newly mapped observed destination was missed");
    const auto current = capture();
    const auto old_capture = input.details.find(0), new_capture = current.details.find(0);
    need(old_capture && new_capture &&
             testing::diff_test::signature(old_capture->target()) !=
                 testing::diff_test::signature(new_capture->target()),
         "Observed-address fixture did not change normalized evidence");
}
// A rebuilt plain external that a library alias resolves reads the default's name, so renaming the default makes the
// proof stale although no name the object uses changed.
void library_alias_default(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root, true);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.symbols[1].name = "__open";
    project.schema_version = 3;
    project.required_features["weak-externals"] = 1;
    project.modules.push_back({"oldnames-open", "oldnames/open", "oldnames/open.obj", "modules/oldnames-open.toml",
                               ModuleOrigin::Library});
    project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                                    {{"oldnames", "OLDNAMES.LIB (one record per byte)", std::string(64, 'a'), "64"}}});
    project.extra_tables.push_back({"evidence/oldnames.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"alias", "weak-external-v1", "external", "oldnames", "1",
          R"({"version":1,"unit_kind":"module","unit":"oldnames-open","name":"_External","fallback_kind":"symbol","search":3})"}}});
    const auto mapping = root / "alias-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_object = f.object_path;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { result = std::move(value); };
        (void)d::image_mode_report(editor.draft(), image, options);
        need(result && result->dependencies.known(), "Library alias dependency proof unavailable");
        return std::move(*result);
    };
    auto input = capture();
    need(input.json.find("weak alias of __open") != std::string::npos,
         "The rebuilt external did not resolve through the library alias");
    const auto before = editor.draft();
    need(editor.apply(std::vector<Operation>{rename("external", "__open_renamed")}, "Rename the default").changed,
         "Default rename failed");
    const auto changes = change_set(before, editor.draft());
    // Alias records are evidence rows, and a mapping with evidence rows is checked in full; the default's name is
    // also among the names the input queries.
    need(!advance(input.dependencies, changes), "A rename of a library alias's default was missed");
    need(capture().json.find("weak alias of __open_renamed") != std::string::npos, "The renamed default did not reach the row");
}
// A relocation records the library alias "alias". A new name in the same record changes neither the relocation nor its
// alias ID, but the original side shows the name.
void recorded_alias_name(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root, true);
    const auto image = load_pe(f.image_path);
    auto project = f.project;
    project.symbols[1].name = "__open";
    project.schema_version = 3;
    project.required_features["weak-externals"] = 1;
    project.modules.push_back({"oldnames-open", "oldnames/open", "oldnames/open.obj", "modules/oldnames-open.toml",
                               ModuleOrigin::Library});
    project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                                    {{"oldnames", "OLDNAMES.LIB (one record per byte)", std::string(64, 'a'), "64"}}});
    const std::string head = R"({"version":1,"unit_kind":"module","unit":"oldnames-open","name":")",
                      tail = R"(","fallback_kind":"symbol","search":3})";
    project.extra_tables.push_back({"evidence/oldnames.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"alias", "weak-external-v1", "external", "oldnames", "1", head + "_open" + tail}}});
    project.references[0].alias_id = "alias";
    const auto mapping = root / "alias-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_object = f.object_path;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { result = std::move(value); };
        (void)d::image_mode_report(editor.draft(), image, options);
        need(result && result->dependencies.known(), "Recorded alias dependency proof unavailable");
        return std::move(*result);
    };
    const auto shown = [](const d::ImageInputUpdate& value) {
        const auto details = value.details.find(0);
        need(details && details->target().references.size() == 1, "The original's reference was not captured");
        return details->target().references[0].recorded_alias;
    };
    const auto input = capture();
    need(shown(input) == "_open", "The original side does not show the alias");
    const auto before = editor.draft();
    MetadataOperation renamed;
    renamed.kind = MetadataKind::Evidence;
    renamed.id = "alias";
    renamed.fields["detail"] = head + "_sopen" + tail;
    need(editor.apply(std::vector<Operation>{renamed}, "Rename the alias").changed, "The alias record did not change");
    need(!advance(input.dependencies, change_set(before, editor.draft())), "A new name of the recorded alias was missed");
    need(shown(capture()) == "_sopen", "The new alias name did not reach the original side");
}
// Your Entry calls your own static _OldHelper, an observed alias of _NewHelper, which another module owns. The call takes no
// address from it, so nothing in the result shows _NewHelper. Moving its allocation into Entry's module gives the call
// that address, so the proof goes stale although the move is outside every range and name the result shows.
void refused_alias_of_a_static(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    auto bytes = read_binary(f.image_path);
    const auto body = [](std::uint8_t distance) {
        return std::vector<std::byte>{std::byte{0xe8}, std::byte{distance}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    };
    std::ranges::copy(body(0x2b), bytes.begin() + 0x200); // To 0x401030, where the mapping has nothing.
    const auto image = parse_pe(bytes);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back(
        {"helper-code", "other", project.contributions.front().section_id, Rva{0x1010}, 1, SectionKind::Code, 1});
    project.symbols.push_back({"helper", "_NewHelper", {}, "helper-code", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Function, 1});
    project.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header,
                                    {{"names", "Earlier names", std::string(64, 'a'), "1"}}});
    project.extra_tables.push_back({"aliases/old.csv", metadata_schema(MetadataKind::Alias).header,
                                    {{"alias", "helper", "_OldHelper", "names", "1"}}});
    const auto mapping = root / "alias-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    auto rebuilt = body(0);
    rebuilt.push_back(std::byte{0xc3});
    const auto object = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{rebuilt}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
         {"helper", "_OldHelper", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"code", 6}, 1}},
        {{"call", "code", 1, RelocationKind::Rel32, "helper", 0}}));
    const auto file = root / "unit.obj";
    testing::PdbDiffFixture::write(file, object.bytes);
    struct Captured { std::optional<std::uint64_t> address; d::ImageInputDependencies input; };
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        options.input_unit = "unit";
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { result = std::move(value); };
        (void)d::image_mode_report(editor.draft(), image, options);
        need(result && result->dependencies.known(), "Refused alias dependency proof unavailable");
        for (std::size_t n = 0; n < 8; ++n)
            if (const auto detail = result->details.find(n); detail && detail->base().name == "Entry") {
                need(detail->base().references.size() == 1, "The call was not read");
                return Captured{detail->base().references.front().target_address, result->dependencies};
            }
        throw std::runtime_error("Entry was not compared");
    };
    const auto input = capture();
    need(!input.address, "A static of another module gave its address through an observed alias");
    const auto before = editor.draft();
    ContributionPatch move;
    move.module_id = "unit";
    need(editor.apply(std::vector<Operation>{ContributionOperation{"helper-code", EditMode::Update, move}}, "Move the helper").changed,
         "The helper was not moved");
    const auto changes = change_set(before, editor.draft());
    need(!changes.full() && !advance(input.input, changes), "The move of a refused alias's symbol was missed");
    need(capture().address == 0x401010, "The moved static does not give its address");
}
// A pair saved under the key of an object with no unit applies only while no module owns its target's name, so a
// proof of that object's results goes stale when the target's owner changes.
void object_key_pairs(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root);
    const auto image = load_pe(f.image_path);
    const auto objects = root / "objects";
    fs::create_directories(objects);
    const auto file = objects / "loose.obj";
    auto project = f.project;
    const auto key = d::object_key(fs::absolute(file).lexically_normal().generic_string());
    project.diff_configuration = parse_diff_configuration(
        {{"diff.toml", "schema_version = 1\n"},
         {"diff/pairs.csv", "id,unit,target,base_symbol\n\"kept\",\"" + key + "\",\"entry\",\"Loose\"\n"}});
    const auto mapping = root / "kept-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto object = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}}},
        {{"loose", "Loose", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}}, {}));
    testing::PdbDiffFixture::write(file, object.bytes);
    const auto capture = [&] {
        std::optional<d::ImageInputUpdate> result;
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.detail_bytes = 4 * 1024 * 1024;
        options.dependency_proofs = true;
        options.input_ready = [&](auto value) { result = std::move(value); };
        (void)d::image_mode_report(editor.draft(), image, options);
        need(result.has_value(), "The input should be captured");
        return std::move(*result);
    };
    const auto row = [](const d::ImageInputUpdate& update) { return Json::parse(update.json).at("symbols").at(0); };
    auto input = capture();
    need(input.dependencies.known() && row(input).at("state") == "unpaired",
         "The fixture should leave the saved pair waiting while a module owns its target");
    const auto before = editor.draft();
    SymbolPatch unowned;
    unowned.contribution_id = "";
    need(editor.apply(std::vector<Operation>{SymbolOperation{"entry", EditMode::Update, unowned}}, "Leave entry without a module")
             .changed,
         "Removing the owner failed");
    need(row(capture()).at("symbol_id") == "entry", "The saved pair should apply once no module owns its target");
    const auto changes = change_set(before, editor.draft());
    need(!changes.full() && !advance(input.dependencies, changes), "A change of who owns a saved pair's target was missed");
}
void limits_and_lifetimes(Fixture& f)
{
    auto before = f.editor->draft();
    auto inputs = f.capture();
    f.apply({rename("entry", "Different"), rename("other-function", "Changed")});
    auto limited = change_set(before, f.editor->draft(), 1);
    need(limited.full() && !advance(inputs.at("unit").dependencies, limited),
         "Over-limit change set produced a partial proof");
    need(f.editor->undo(), "Limit fixture Undo failed");
    auto low = f.capture(4096);
    need(!low.at("unit").dependencies.known() && !low.at("unit").dependencies.reason().empty(),
         "Under-budget read set silently truncated its dependencies");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)change_set(before, f.editor->draft(), 4096, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled change capture continued");
    auto identity = change_set(before, before);
    cancelled = false;
    try {
        (void)advance(inputs.at("unit").dependencies, identity, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled dependency advance continued");
    auto original = inputs.at("unit").dependencies;
    auto prior = before;
    NativeTaskControl callback;
    callback.progress = [&](const auto& p) {
        if (p.phase == "image-input-dependencies-advanced") {
            inputs.clear();
            before = {};
            identity = {};
        }
    };
    auto advanced = advance(original, identity, &callback);
    need(advanced && detail::ProjectReadAccess::same_source(advanced->source(), prior),
         "Progress destroyed retained proof source");
    std::cout << "Fixture edit materializations: " << f.editor->draft().work_stats().legacy_materializations
              << "; capture/change/advance checked independently\n";
}
void benchmark(const fs::path& root)
{
    fs::create_directories(root);
    const auto fixture = testing::make_diff_latency_fixture(root, true);
    const auto image = load_pe(fixture.image);
    detail::RevisionEditor editor(load_project_snapshot(fixture.project));
    const auto digest = editor.draft().digest();
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object;
    options.input_unit = "unit";
    options.detail_bytes = 16 * 1024 * 1024;
    options.dependency_proofs = true;
    std::optional<d::ImageInputUpdate> input;
    options.input_ready = [&](auto value) { input = std::move(value); };
    (void)d::image_mode_report(editor.draft(), image, options);
    need(input && input->dependencies.known(), "Large-mapping dependency capture unavailable");
    need(editor.draft().symbols().size() == 20001 && editor.draft().references().size() == 100001,
         "Dependency latency fixture lost its large mapping");
    auto cursor = input->dependencies;
    std::vector<double> samples;
    for (unsigned n = 0; n < 32; ++n) {
        const auto before = editor.draft();
        SymbolPatch patch;
        patch.name = n % 2 ? "_x5000" : "_renamed_x5000";
        need(editor
                 .apply(std::vector<Operation>{SymbolOperation{"x5000", EditMode::Update, patch}},
                        "Dependency latency name edit")
                 .changed,
             "Latency edit failed");
        const auto started = std::chrono::steady_clock::now();
        auto delta = change_set(before, editor.draft());
        auto next = advance(cursor, delta);
        const auto elapsed =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
        if (delta.full() || delta.symbol_changes() != 1 || !next)
            std::cerr << "iteration " << n << "; full=" << delta.full() << "; reason=" << delta.reason()
                      << "; symbols=" << delta.symbol_changes() << "; references=" << delta.reference_changes()
                      << "; owners=" << delta.owner_changes() << "; known=" << cursor.known() << "\n";
        need(!delta.full() && delta.symbol_changes() == 1 && next, "Unrelated name edit lost typed dependency proof");
        cursor = std::move(*next);
        samples.push_back(elapsed);
    }
    auto before = *input;
    input.reset();
    (void)d::image_mode_report(editor.draft(), image, options);
    need(input.has_value(), "Fresh latency capture missing");
    same_frozen(before, *input);
    for (unsigned n = 0; n < 32; ++n)
        need(editor.undo(), "Latency Undo failed");
    need(editor.draft().work_stats().legacy_materializations == 0 &&
             load_project_snapshot(fixture.project).project().digest == digest,
         "Latency proof mutated/materialized mapping");
    std::ranges::sort(samples);
    const auto p95 = samples[static_cast<std::size_t>(std::ceil(samples.size() * 0.95)) - 1];
#ifdef NDEBUG
    constexpr bool gate = true;
#else
    constexpr bool gate = false;
#endif
    double scale = 1;
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996) // getenv: the test only reads its own setting.
#endif
    const char* value = std::getenv("DIFFZILLA_TIMING_GATE_SCALE");
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    if (value) {
        std::size_t used = 0;
        scale = std::stod(value, &used);
        need(used == std::string_view(value).size() && std::isfinite(scale) && scale >= 1, "Invalid timing gate scale");
    }
    const Json result{
        {"schema", "diffzilla.image-dependency-latency"},
        {"schema_version", 1},
        {"symbols", 20001},
        {"references", 100001},
        {"instructions", 2000},
        {"samples_ms", samples},
        {"p95_ms", p95},
        {"maximum_ms", samples.back()},
        {"limit_ms", 5},
        {"scale", scale},
        {"gate_active", gate},
        {"scope", "Typed retained name delta and dependency advance; excludes edits, normalization, GUI and paint"}};
    std::cout << result.dump(2) << '\n';
    need(!gate || p95 < 5 * scale, "Typed dependency advance exceeded its 5 ms Release gate");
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
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-image-dependencies-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{root};
    try {
        fs::create_directories(root);
        if (argc == 2 && std::string_view(argv[1]) == "--benchmark") {
            benchmark(root);
            return 0;
        }
        need(argc == 1, "Dependency test accepts only --benchmark");
        Fixture f(root);
        names_and_refs(f);
        geometry_and_rows(f);
        decision_scope(f);
        anchor_names(f);
        raw_names(f);
        unresolved_address(root / "observed");
        library_alias_default(root / "alias");
        refused_alias_of_a_static(root / "refused-alias");
        limits_and_lifetimes(f);
        fs::create_directories(root / "annotated");
        Fixture annotated(root / "annotated", true);
        names_and_refs(annotated);
        geometry_and_rows(annotated);
        std::cout << "diff_image_dependencies_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"module_label_changes", [] { ::diffzilla::test::TempDir root; module_label_changes(root.path()); }},
        {"names_and_refs", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture f(root); names_and_refs(f); }},
        {"geometry_and_rows", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture f(root); geometry_and_rows(f); }},
        {"decision_scope", [] { ::diffzilla::test::TempDir root; Fixture f(root.path()); decision_scope(f); }},
        {"anchor_names", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture f(root); anchor_names(f); }},
        {"raw_names", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture f(root); raw_names(f); }},
        {"unresolved_address", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); unresolved_address(root / "observed"); }},
        {"object_key_pairs", [] { ::diffzilla::test::TempDir root_dir; object_key_pairs(root_dir.path() / "kept"); }},
        {"library_alias_default", [] { ::diffzilla::test::TempDir root_dir; library_alias_default(root_dir.path() / "alias"); }},
        {"recorded_alias_name", [] { ::diffzilla::test::TempDir root_dir; recorded_alias_name(root_dir.path() / "alias"); }},
        {"refused_alias_of_a_static", [] { ::diffzilla::test::TempDir root_dir; refused_alias_of_a_static(root_dir.path() / "alias"); }},
        {"limits_and_lifetimes", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture f(root); limits_and_lifetimes(f); }},
        {"names_and_refs_2", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture annotated(root / "annotated", true); names_and_refs(annotated); }},
        {"geometry_and_rows_2", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directories(root / "annotated"); Fixture annotated(root / "annotated", true); geometry_and_rows(annotated); }},
    });
}
