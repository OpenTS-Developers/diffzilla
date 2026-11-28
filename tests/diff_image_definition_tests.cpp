#include "diff_image_run.hpp"
#include "diff_image_replay.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "diffzilla/diff_literals.hpp"
#include <cstdlib>
#include "revision_editor.hpp"
#include "project_read_access.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
#ifdef DIFFZILLA_DEFINITION_FAILURE_TESTS
#ifdef _DEBUG
#error Run definition dependency allocation injection only in Release.
#endif
#include "allocation_counter.hpp"
#endif
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace
{
void need(bool b, const char* message)
{
    if (!b)
        throw std::runtime_error(message);
}
d::ImageRevisionChanges change_set(const ProjectReadView& before, const ProjectReadView& after)
{
    const auto a = before.work_stats().legacy_materializations, b = after.work_stats().legacy_materializations;
    auto result = d::image_revision_changes(before, after);
    need(before.work_stats().legacy_materializations == a && after.work_stats().legacy_materializations == b,
         "Definition change capture materialized a mapping");
    return result;
}
std::optional<d::ImageInputDependencies> advanced(const d::ImageInputDependencies& input,
                                                  const d::ImageRevisionChanges& changes,
                                                  const NativeTaskControl* control = nullptr)
{
    const auto before = input.source(), after = changes.after();
    const auto a = before.work_stats().legacy_materializations, b = after.work_stats().legacy_materializations;
    auto result = input.advance(changes, control);
    need(before.work_stats().legacy_materializations == a && after.work_stats().legacy_materializations == b,
         "Definition proof advancement materialized a mapping");
    return result;
}
struct Capture {
    d::ImageModeReport report;
    d::ImageInputUpdate input;
    std::shared_ptr<const d::ImageAnalysisContext> context;
};
struct Definition {
    d::ImageInputDependencies proof;
    d::ImageDetailCollection details;
    std::size_t index = 0;
};
Capture capture(const ProjectReadView& model, const PeImage& image, const fs::path& file)
{
    d::ImageModeOptions options;
    options.rebuilt_object = file;
    options.input_unit = "unit";
    options.input_cache_bytes = 4 * 1024 * 1024;
    options.detail_bytes = 8 * 1024 * 1024;
    options.dependency_proofs = true;
    Capture result;
    const auto materialized = model.work_stats().legacy_materializations;
    auto run = d::start_image_analysis(model, image, options, {}, true, 1);
    while (run.next()) {
        auto step = run.take_step();
        result.context = step.context;
        if (step.input)
            result.input = std::move(*step.input);
    }
    result.report = run.take_report();
    need(result.context && result.input.dependencies.known(), "Fixture input proof unavailable");
    need(model.work_stats().legacy_materializations == materialized,
         "Definition fixture capture materialized its mapping");
    return result;
}
Definition definition(const ProjectReadView& model, const PeImage& image, const d::Object& object,
                      const Capture& captured, std::string_view name)
{
    const auto rows = Json::parse(captured.input.json).at("symbols");
    for (std::size_t n = 0; n < rows.size(); ++n)
        if (rows[n].at("name").get_ref<const std::string&>() == name) {
            auto value = captured.input.details.find(n);
            need(value.has_value(), "Missing normalized definition capture");
            d::ImageCaptureBuilder one(8 * 1024 * 1024, value->options());
            one.add(0, d::SymbolInput(value->target()), d::SymbolInput(value->base()), {});
            Definition result;
            result.details = one.finish("synthetic-definition");
            result.index = rows[n].at("base_symbol_index").get<std::size_t>();
            const auto materialized = model.work_stats().legacy_materializations;
            result.proof = d::ImageDependencyBuilder::capture_definition(model, image, object, result.index,
                                                                         result.details, "unit", 8 * 1024 * 1024);
            need(result.proof.known() && result.proof.matches_definition(result.index) &&
                     !result.proof.matches_input(0),
                 "Definition proof lost its scope");
            need(model.work_stats().legacy_materializations == materialized,
                 "Definition read-set capture materialized its mapping");
            return result;
        }
    throw std::runtime_error("Missing requested rebuilt row");
}
[[maybe_unused]] void same(const Definition& a, const Definition& b)
{
    const auto x = a.details.find(0), y = b.details.find(0);
    need(x && y && testing::diff_test::signature(x->target()) == testing::diff_test::signature(y->target()) &&
             testing::diff_test::signature(x->base()) == testing::diff_test::signature(y->base()),
         "Advanced definition disagrees with fresh normalization");
}
struct Fixture {
    testing::DiffFixture f;
    PeImage image;
    d::Object object;
    std::unique_ptr<detail::RevisionEditor> editor;
    fs::path file, mapping;
    explicit Fixture(const fs::path& root)
        : f(root, true), image(load_pe(f.image_path)), object(d::load_coff(f.object_path)), file(root / "two.obj"),
          mapping(root / "shared-owner")
    {
        auto bytes = read_binary(f.image_path);
        const std::vector<std::byte> body{std::byte{0xa1}, std::byte{4}, std::byte{0x20},
                                          std::byte{0x40}, std::byte{0}, std::byte{0xc3}};
        std::copy(body.begin(), body.end(), bytes.begin() + 0x210);
        image = parse_pe(bytes);
        testing::PdbDiffFixture::write(f.image_path, bytes);
        auto project = f.project;
        project.image.sha256 = image.sha256();
        project.contributions.front().size = 0x30;
        project.symbols.push_back(
            {"other", "Other", {}, "code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
        project.symbols.push_back({"other-external", "_OtherExternal", {}, {}, Rva{0x2004}});
        project.references.push_back(
            {"other-field", "code", Rva{0x1011}, RelocationKind::Dir32, "other-external", 0, Rva{0x2004}});
        save_project_new(project, mapping);
        editor = std::make_unique<detail::RevisionEditor>(load_project_snapshot(mapping));
        const auto data = image.read(Rva{0x1000}, 0x16);
        const auto emitted = emit_coff(ExportPlan(
            {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{data}}},
            {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
             {"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 16}, 6},
             {"external", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
             {"other-external",
              "_OtherExternal",
              SymbolBinding::External,
              SymbolKind::Data,
              UndefinedSymbol{Rva{0x2004}},
              {}}},
            {{"field", "text", 1, RelocationKind::Dir32, "external", 0},
             {"other-field", "text", 17, RelocationKind::Dir32, "other-external", 0}}));
        testing::PdbDiffFixture::write(file, emitted.bytes);
        object = d::parse_coff(emitted.bytes);
    }
    Capture read() const { return capture(editor->draft(), image, file); }
    Definition def(const Capture& c, std::string_view name) const
    {
        return definition(editor->draft(), image, object, c, name);
    }
    void apply(Operation operation)
    {
        need(editor->apply(std::vector<Operation>{std::move(operation)}, "Definition dependency edit").changed,
             "Fixture edit failed");
    }
    void undo() { need(editor->undo(), "Fixture Undo failed"); }
};
[[maybe_unused]] void scoped_changes(Fixture& f)
{
    auto before = f.editor->draft();
    const auto captured = f.read();
    auto a = f.def(captured, "Entry"), b = f.def(captured, "Other");
    const auto delta = [&] { return change_set(before, f.editor->draft()); };
    const auto reset = [&] {
        f.undo();
        before = f.editor->draft();
        const auto restored = f.read();
        a = f.def(restored, "Entry");
        b = f.def(restored, "Other");
    };
    const auto advances = [&](bool yes_a, bool yes_b, const char* why) {
        const auto changes = delta();
        need(!changes.full() && advanced(a.proof, changes).has_value() == yes_a &&
                 advanced(b.proof, changes).has_value() == yes_b,
             why);
        const auto fresh = f.read();
        if (yes_a)
            same(a, f.def(fresh, "Entry"));
        if (yes_b)
            same(b, f.def(fresh, "Other"));
    };
    SymbolPatch rename;
    rename.name = "RenamedOther";
    f.apply(SymbolOperation{"other", EditMode::Update, rename});
    advances(true, false, "Unrelated function rename invalidated its whole contribution");
    need(!advanced(captured.input.dependencies, delta()), "Whole-input proof ignored its changed definition");
    reset();
    RelocationPatch reject;
    reject.state = ReferenceState::Rejected;
    f.apply(RelocationOperation{"other-field", EditMode::Update, reject});
    advances(true, false, "Unrelated reference rejection invalidated the wrong function");
    reset();
    RelocationPatch move;
    move.source = Rva{0x1005};
    move.state = ReferenceState::Rejected;
    f.apply(RelocationOperation{"other-field", EditMode::Update, move});
    advances(false, false, "Moving a crossing field missed either old or new source extent");
    reset();
    SymbolPatch referenced;
    referenced.name = "ChangedExternal";
    f.apply(SymbolOperation{"external", EditMode::Update, referenced});
    advances(false, true, "Referenced target change invalidated the wrong definition");
    reset();
    ContributionPatch alignment;
    alignment.alignment = std::uint32_t(2);
    f.apply(ContributionOperation{"code", EditMode::Update, alignment});
    advances(false, false, "Contribution geometry was treated as an unrelated source edit");
    reset();
    ContributionPatch overlap;
    overlap.module_id = "unit";
    overlap.section_id = before.contributions().at(0).section_id;
    overlap.rva = Rva{0x1024};
    overlap.size = 4;
    overlap.kind = SectionKind::Code;
    f.apply(ContributionOperation{"overlap", EditMode::Add, overlap, true});
    advances(false, false, "Competing storage outside executable extents missed contribution-wide diagnostics");
    reset();
    SymbolPatch inside;
    inside.binding = SymbolBinding::Local;
    inside.kind = SymbolKind::Data;
    inside.name = "InsideEntry";
    inside.contribution_id = "code";
    inside.rva = Rva{0x1002};
    inside.size = std::uint64_t(1);
    f.apply(SymbolOperation{"inside", EditMode::Add, inside});
    advances(false, true, "Symbol insertion lost definition-local geometry");
    reset();
    SymbolPatch end;
    end.size = std::uint64_t(8);
    f.apply(SymbolOperation{"other", EditMode::Update, end});
    advances(true, false, "Changed function extent invalidated an unrelated known extent");
    f.undo();
    SymbolPatch inferred;
    inferred.size = ClearField{};
    f.apply(SymbolOperation{"entry", EditMode::Update, inferred});
    before = f.editor->draft();
    const auto inferred_capture = f.read();
    const auto inferred_a = f.def(inferred_capture, "Entry");
    SymbolPatch farther;
    farther.rva = Rva{0x1020};
    f.apply(SymbolOperation{"other", EditMode::Update, farther});
    need(!advanced(inferred_a.proof, delta()), "A moving inferred end boundary kept the old normalization");
    f.undo();
    f.undo();
    std::cout << "Fixture edit materializations: " << f.editor->draft().work_stats().legacy_materializations
              << "; proof operations checked independently\n";
}
[[maybe_unused]] void scopes_and_bounds(Fixture& f)
{
    const auto model = f.editor->draft();
    auto captured = f.read();
    const auto a = f.def(captured, "Entry"), b = f.def(captured, "Other");
    need(!a.proof.matches_definition(b.index), "Definition scope accepted another raw symbol index");
    need(!d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, b.index, a.details, "unit",
                                                        8 * 1024 * 1024)
              .known(),
         "Definition proof accepted another normalized row's raw name");
    need(!d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, a.index, captured.input.details,
                                                        "unit", 8 * 1024 * 1024)
              .known(),
         "Definition proof accepted a multi-row collection");
    need(!d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, a.index, {}, "unit", 8 * 1024 * 1024)
              .known(),
         "Definition proof accepted missing capture storage");
    need(!d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, a.index, a.details, "unit", 4096)
              .known(),
         "Definition proof truncated its read set under a small budget");
    bool invalid = false;
    try {
        (void)d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, f.object.symbols().size(),
                                                            a.details, "unit", 8 * 1024 * 1024);
    } catch (const ValidationError&) {
        invalid = true;
    }
    need(invalid, "Definition proof accepted an out-of-range raw symbol index");
    const auto empty_delta = change_set(model, model);
    auto wrong = captured.input;
    wrong.dependencies = a.proof;
    need(!d::replay_image_input(wrong, *captured.context, *captured.context, empty_delta, 1),
         "Definition proof masqueraded as a completed-input proof");
    std::vector<d::ImageInputDependencies> definition_proofs{a.proof};
    need(!d::ImageDependencyBuilder::complete(model, captured.report, *captured.context, definition_proofs,
                                              8 * 1024 * 1024)
              .known(),
         "Definition proof masqueraded as a complete-report input proof");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, a.index, a.details, "unit",
                                                            8 * 1024 * 1024, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Definition capture ignored cancellation");
    auto owned = a.proof;
    auto changes = empty_delta;
    control = {};
    control.progress = [&](const auto&) {
        owned = {};
        changes = {};
    };
    auto retained = advanced(owned, changes, &control);
    need(retained && retained->matches_definition(a.index), "Callback release lost definition source or scope");
}
[[maybe_unused]] void observed_shadow(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture f(root);
    auto bytes = read_binary(f.image_path);
    const std::vector<std::byte> body{std::byte{0xa1}, std::byte{0x14}, std::byte{0x10},
                                      std::byte{0x40}, std::byte{0},    std::byte{0xc3}};
    std::copy(body.begin(), body.end(), bytes.begin() + 0x200);
    const auto image = parse_pe(bytes);
    testing::PdbDiffFixture::write(f.image_path, bytes);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.contributions.push_back(
        {"destination", "unit", project.contributions.front().section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
    project.symbols.push_back(
        {"data", "_ObservedData", {}, "destination", Rva{0x1010}, SymbolBinding::External, SymbolKind::Data, 6});
    const auto mapping = root / "observed";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto emitted = emit_coff(
        ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
                   {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                    {"destination", "_Missing", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{}}, {}}},
                   {{"field", "text", 1, RelocationKind::Dir32, "destination", 0}}));
    const auto file = root / "observed.obj";
    testing::PdbDiffFixture::write(file, emitted.bytes);
    const auto object = d::parse_coff(emitted.bytes);
    const auto before = editor.draft();
    const auto old = capture(before, image, file);
    const auto a = definition(before, image, object, old, "Entry");
    need(a.details.find(0)->target().references.size() == 1 &&
             a.details.find(0)->target().references.front().state == d::ReferenceState::Observed,
         "Shadow fixture did not capture its original-address observation");
    SymbolPatch shadow;
    shadow.binding = SymbolBinding::Local;
    shadow.kind = SymbolKind::Data;
    shadow.name = "_Shadow";
    shadow.contribution_id = "destination";
    shadow.rva = Rva{0x1012};
    shadow.size = std::uint64_t(1);
    need(editor.apply(std::vector<Operation>{SymbolOperation{"shadow", EditMode::Add, shadow}}, "Insert nearer symbol")
             .changed,
         "Shadow insertion failed");
    const auto changes = change_set(before, editor.draft());
    need(!advanced(old.input.dependencies, changes),
         "Whole-input proof missed a nearer short symbol in its observed-address search");
    need(!changes.full() && !advanced(a.proof, changes),
         "Nearer short symbol did not invalidate the predecessor address search");
    const auto fresh = capture(editor.draft(), image, file);
    const auto b = definition(editor.draft(), image, object, fresh, "Entry");
    need(testing::diff_test::signature(a.details.find(0)->target()) !=
             testing::diff_test::signature(b.details.find(0)->target()),
         "Shadow fixture failed to change actual normalization");
}
[[maybe_unused]] void literal_fields(const fs::path& root)
{
    fs::create_directory(root);
    testing::DiffFixture f(root, true);
    auto raw = read_binary(f.image_path);
    const auto original = load_pe(f.image_path);
    const auto offset = original.file_offset(Rva{0x2000}, 8);
    need(offset.has_value(), "Literal fixture has no initialized data backing");
    // The four interior bytes encode the original Entry VA. The literal name
    // is derived from all eight stored bits, not a user-assigned float name.
    const std::vector<std::byte> value{std::byte{0}, std::byte{0}, std::byte{0x10}, std::byte{0x40},
                                       std::byte{0}, std::byte{0}, std::byte{0},    std::byte{0}};
    std::copy(value.begin(), value.end(), raw.begin() + *offset);
    const auto name = d::real_literal_name(value, d::RealNameFormat::RawBits);
    need(name.has_value(), "Literal fixture cannot derive a byte-accurate name");
    const auto image = parse_pe(raw);
    testing::PdbDiffFixture::write(f.image_path, raw);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.symbols.at(1).name = *name;
    const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; });
    need(section != project.sections.end(), "Literal fixture data section is missing");
    project.contributions.push_back(
        {"literal-owner", "unit", section->id, Rva{0x2000}, 8, SectionKind::ReadOnlyData, 1});
    const auto mapping = root / "literal-project";
    save_project_new(project, mapping);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto before = editor.draft();
    const auto emitted = emit_coff(
        ExportPlan({{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}}},
                   {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                    {"external", *name, SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}}},
                   {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}));
    const auto file = root / "literal.obj";
    testing::PdbDiffFixture::write(file, emitted.bytes);
    const auto object = d::parse_coff(emitted.bytes);
    const auto old = capture(before, image, file);
    const auto a = definition(before, image, object, old, "Entry");
    need(a.details.find(0)->target().references.at(0).target_value_hash.has_value(),
         "Literal fixture has no original value evidence");
    RelocationPatch field;
    field.contribution_id = "literal-owner";
    field.source = Rva{0x2001};
    field.kind = RelocationKind::Dir32;
    field.target_id = "entry";
    field.addend = 0;
    field.observed_target = Rva{0x1000};
    field.state = ReferenceState::Accepted;
    need(editor
             .apply(std::vector<Operation>{RelocationOperation{"literal-field", EditMode::Add, field}},
                    "Review symbolic field inside literal")
             .changed,
         "Literal symbolic field edit failed");
    const auto changes = change_set(before, editor.draft());
    need(!changes.full(), "Literal fixture did not preserve typed reference changes");
    need(!advanced(old.input.dependencies, changes), "Whole-input proof missed a symbolic field inside a real literal");
    need(!advanced(a.proof, changes), "Definition proof missed a symbolic field inside a real literal");
    const auto fresh = capture(editor.draft(), image, file);
    const auto b = definition(editor.draft(), image, object, fresh, "Entry");
    need(testing::diff_test::signature(a.details.find(0)->target()) !=
             testing::diff_test::signature(b.details.find(0)->target()),
         "Literal symbolic-field edit did not change fresh normalization");
}
#ifdef DIFFZILLA_DEFINITION_FAILURE_TESTS
void faults(Fixture& f)
{
    using namespace diffzilla::benchmark;
    const auto before = f.editor->draft();
    const auto original = f.read();
    const auto a = f.def(original, "Entry"), b = f.def(original, "Other");
    const auto digest = before.digest();
    const auto bytes = read_binary(f.file);
    const auto stable = [&] {
        need(read_binary(f.file) == bytes && load_project_snapshot(f.mapping).project().digest == digest &&
                 before.work_stats().legacy_materializations == 0,
             "Definition fault mutated/materialized its source");
    };
    const auto capture_one = [&] {
        return d::ImageDependencyBuilder::capture_definition(before, f.image, f.object, a.index, a.details, "unit",
                                                             8 * 1024 * 1024);
    };
    begin_allocations();
    auto baseline = capture_one();
    const auto count = end_allocations().calls;
    need(baseline.known(), "Definition fault baseline unavailable");
    std::cout << "definition capture: " << count << " positions\n";
    for (std::uint64_t n = 0; n < count; ++n) {
        std::optional<d::ImageInputDependencies> value;
        fail_allocation_after(n);
        try {
            value = capture_one();
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Definition fault position did not execute");
        if (value)
            need(value->matches_definition(a.index), "Definition fault returned an unknown or wrong-scope proof");
        stable();
    }
    RelocationPatch reject;
    reject.state = ReferenceState::Rejected;
    f.apply(RelocationOperation{"other-field", EditMode::Update, reject});
    const auto after = f.editor->draft();
    const auto make_delta = [&] { return change_set(before, after); };
    begin_allocations();
    auto delta = make_delta();
    const auto delta_count = end_allocations().calls;
    need(advanced(a.proof, delta).has_value() && !advanced(b.proof, delta),
         "Reference fault baseline lost scoped changes");
    std::cout << "definition field delta: " << delta_count << " positions\n";
    for (std::uint64_t n = 0; n < delta_count; ++n) {
        std::optional<d::ImageRevisionChanges> value;
        fail_allocation_after(n);
        try {
            value = make_delta();
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Field delta fault position did not execute");
        if (value)
            need(!value->full() && advanced(a.proof, *value).has_value() && !advanced(b.proof, *value),
                 "Field delta fault returned incomplete scope evidence");
        stable();
    }
    begin_allocations();
    auto advanced_value = advanced(a.proof, delta);
    const auto advanced_count = end_allocations().calls;
    need(advanced_value && advanced_count == 0, "Successful definition advancement allocated");
    need(capture_one().known(), "Definition capture retry failed");
    f.undo();
    stable();
}
#endif
} // namespace
int main()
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
        ("diffzilla-definition-proof-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{root};
    try {
        fs::create_directory(root);
        Fixture f(root);
#ifdef DIFFZILLA_DEFINITION_FAILURE_TESTS
        faults(f);
#else
        literal_fields(root / "literal");
        observed_shadow(root / "shadow");
        scoped_changes(f);
        scopes_and_bounds(f);
#endif
        std::cout << "diff_image_definition_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
