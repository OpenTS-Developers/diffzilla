#include "storage_compiler_fixture.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/metadata.hpp"
#include "weak_decision_index.hpp"
#include "revision_editor.hpp"
#include <iostream>
#include <fstream>
#include "test_case.hpp"
using namespace diffzilla;
namespace {
std::filesystem::path evidence_root;
Project fixture(const PeImage& image, bool ordinary = false)
{
    auto p = testing::lifecycle_switch_project(image);
    p.schema_version = 3; p.required_features["weak-externals"] = 1;
    auto& source = p.extra_tables.front().rows;
    source.push_back({"weak-source", "Synthetic weak compiler notes", sha256("Weak compiler notes"), "2"});
    p.extra_tables.push_back({"evidence/weak-compiler.csv", metadata_schema(MetadataKind::Evidence).header,
        {{"declaration", "weak-external-v1", "function", "weak-source", "1",
          R"({"version":1,"unit_kind":"module","unit":"module","name":"_Weak","fallback_kind":"symbol","search":2})"},
         {"expression", ordinary ? "weak-reference-v2" : "weak-reference-v1", "entry0", "weak-source", "2",
          ordinary ? R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"module","context":"canonical","source":""})"
                   : R"({"version":1,"declaration":"declaration","context":"canonical","source":"","addend":16})"}}});
    return p;
}
void emit_case(std::string_view name, const Project& p, const PeImage& image, bool expected, bool expected_public)
{
    const auto source = detail::capture_compiler_proof_bytes(p, image);
    testing::storage_compiler_need(bool(source), "Missing emitted compiler source");
    bool ready = false, public_ready = false;
    std::string problem;
    try { (void)detail::weak_externals_with_bytes(p, image, source); ready = true; }
    catch (const ValidationError& error) { problem = error.what(); }
    try { (void)weak_externals(p); public_ready = true; }
    catch (const ValidationError&) {}
    testing::storage_compiler_need(ready == expected && public_ready == expected_public,
        "Weak proposal readiness differs from explicit fixture expectation: " + std::string(name) + " " + problem);
    if (evidence_root.empty()) return;
    const auto directory = evidence_root / name;
    testing::storage_compiler_need(std::filesystem::create_directory(directory), "Need a new weak proposal case");
    auto base = p;
    nlohmann::json rows = nlohmann::json::array();
    for (auto& table : base.extra_tables) if (table.path.starts_with("evidence/")) {
        for (const auto& row : table.rows)
            if (row.size() == 6 && is_weak_evidence_kind(row[1])) rows.push_back(row);
        std::erase_if(table.rows, [](const auto& row) { return row.size() >= 2 && is_weak_evidence_kind(row[1]); });
    }
    std::erase_if(base.extra_tables, [](const auto& table) { return table.path.starts_with("evidence/") && table.rows.empty(); });
    // Save only the admitted base. The weak rows remain an explicit proposal;
    // writing this fixture never claims public admission for the full model.
    save_project_new(base, directory / "native");
    if (expected_public) {
        save_project_new(p, directory / "pending");
        const auto loaded = load_project(directory / "pending");
        if (name == "weak-changed") {
            auto snapshot = load_project_snapshot(directory / "pending");
            detail::RevisionEditor editor(snapshot);
            SymbolPatch rename; rename.name = "_switchRenamed";
            const std::vector<Operation> operations{SymbolOperation{"function", EditMode::Update, rename}};
            testing::storage_compiler_need(editor.apply(operations, "Rename pending fallback").changed &&
                editor.undo() && editor.redo(), "Pending weak metadata did not survive shared history");
            const auto committed = commit_project_changes(editor.base(), editor.prepare_save("Save pending weak rename"));
            editor.mark_saved(committed.snapshot);
            const auto& saved = committed.snapshot.project();
            const auto field = std::ranges::find(saved.references, std::string("entry0"), &ProjectReference::id);
            testing::storage_compiler_need(field != saved.references.end() && field->observed_target == Rva{0x1010} &&
                field->addend == 22 && weak_externals(editor.draft()).byte_basis == WeakByteBasis::CompilerPending,
                "Pending weak history/save changed observations, intent or basis");
        }
        const auto pending = weak_externals(loaded);
        testing::storage_compiler_need(pending.byte_basis == WeakByteBasis::CompilerPending &&
            pending.original_image_sha256.empty() && pending.compiler_patch_set_sha256.empty(),
            "Saved pending weak metadata acquired proof authority");
        const auto model = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(loaded)));
        diff::ProjectByteCache cache;
        bool cached = false;
        try { cached = bool(cache.capture(model, image)); }
        catch (const ValidationError&) {}
        testing::storage_compiler_need(cached == expected && cache.work().weak_checks == 1 &&
            (cached || !cache.patches()) && model.work_stats().legacy_materializations == 0,
            "Pending snapshot cache bypassed its weak proof or family policy");
        if (cached) {
            testing::storage_compiler_need(cache.capture(model, image) && cache.work().weak_hits == 1,
                "Exact weak proof was not reused");
            std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
            bool caught = false;
            try { (void)cache.capture(model, image, &cancelled); } catch (const TaskCancelled&) { caught = true; }
            testing::storage_compiler_need(caught && !cache.patches(), "Cancelled weak cache retained ready authority");
            testing::storage_compiler_need(cache.capture(model, image) && cache.work().weak_checks == 2,
                "Cancelled weak cache retained a positive proof key");
        }
    }
    std::ofstream pe(directory / "original.exe", std::ios::binary);
    pe.exceptions(std::ios::badbit | std::ios::failbit);
    const auto bytes = image.bytes();
    pe.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); pe.close();
    bool changed = false;
    for (const auto& record : source->records())
        changed |= !record.preimage_sha256 || *record.preimage_sha256 != record.observed_sha256;
    const nlohmann::json descriptor{{"expected_ready", expected}, {"expected_public", expected_public},
        {"native_ready", ready}, {"native_public", public_ready}, {"native_problem", problem}, {"changed", changed},
        {"post_link_patch_set_sha256", source->sha256()}, {"weak_rows", std::move(rows)}};
    std::ofstream output(directory / "proposal.json", std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit); output << descriptor.dump(2) << '\n';
}
void verify(const Project& p, const PeImage& image, const NativeTaskControl* control = nullptr)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    const auto source = detail::capture_compiler_proof_bytes(p, image);
    testing::storage_compiler_need(bool(source), "Missing compiler fixture capture");
    const auto result = detail::weak_externals_with_bytes(p, image, source, {}, 128u * 1024 * 1024, control);
    testing::storage_compiler_need(result.byte_basis == WeakByteBasis::CompilerChecked &&
        result.original_image_sha256 == image.sha256() && result.compiler_patch_set_sha256 == source->sha256(),
        "Weak byte proof lost its basis identities");
    testing::storage_compiler_need(result.declarations.size() == 1 &&
        result.projections.size() + result.ordinary_overrides.size() == 1, "Weak compiler capture lost its exact expressions");
}
void cache_controls(const PeImage& image)
{
    auto good = fixture(image);
    good.extra_tables[1].rows.push_back({"ordinary-second", "weak-reference-v2", "entry1", "weak-source", "2",
        R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"module","context":"canonical","source":""})"});
    testing::storage_compiler_patch(good, 0x1024, 4, image.read(Rva{0x1024}, 4));
    const auto retain = [](Project p) {
        validate_structure(p);
        return ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(p))));
    };
    const auto valid = retain(good);
    diff::ProjectByteCache cache;
    testing::storage_compiler_need(cache.capture(valid, image) && cache.work().weak_checks == 1,
        "Weak cache did not audit the whole model");
    auto bad = good; bad.references[2].observed_target = Rva{0x1010};
    const auto invalid = retain(std::move(bad));
    testing::storage_compiler_refuses([&] { (void)cache.capture(invalid, image); }, "ordinary-second");
    testing::storage_compiler_need(!cache.patches() && cache.work().weak_checks == 2,
        "Non-selected invalid weak field exposed a ready capture");
    testing::storage_compiler_need(cache.capture(valid, image) && cache.work().weak_checks == 3 &&
        valid.work_stats().legacy_materializations == 0 && invalid.work_stats().legacy_materializations == 0,
        "Weak cache failure retained positive authority or flattened the project");
    auto bare = fixture(image);
    bare.required_features["post-link-patches"] = 1;
    bare.references[1].addend = 22;
    auto expression = nlohmann::json::parse(bare.extra_tables[1].rows[1][5]);
    expression["addend"] = 22; bare.extra_tables[1].rows[1][5] = expression.dump();
    const auto unsupported = retain(std::move(bare));
    testing::storage_compiler_refuses([&] { (void)cache.capture(unsupported, image); }, "compiler/current");
    testing::storage_compiler_need(!cache.patches(), "Bare feature flag excused a wrong weak field");
}
void controls()
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    cache_controls(image);
    {
        const auto original = fixture(image);
        testing::storage_compiler_need(detail::weak_externals_for_context(original, image).byte_basis == WeakByteBasis::Original,
            "Raw context did not retain original metadata semantics");
        testing::storage_compiler_refuses([&] {
            (void)detail::weak_externals_for_context(original, image, {}, 0);
        }, "mapping memory budget");
    }
    for (bool ordinary : {false, true}) {
        auto equal = fixture(image, ordinary);
        testing::storage_compiler_need(weak_externals(equal).declarations.size() == 1, "Raw weak control invalid");
        testing::storage_compiler_patch(equal, 0x1024, 4, image.read(Rva{0x1024}, 4));
        verify(equal, image);
        const auto pending = weak_externals(equal);
        testing::storage_compiler_need(pending.byte_basis == WeakByteBasis::CompilerPending &&
            pending.original_image_sha256.empty() && pending.compiler_patch_set_sha256.empty(),
            "Pending metadata acquired byte authority");
        testing::storage_compiler_refuses([&] { (void)detail::WeakDecisionIndex(pending); }, "compiler-pending");
        const auto capture = detail::capture_weak_context(equal, image);
        testing::storage_compiler_need(capture.bytes &&
            capture.model.byte_basis == WeakByteBasis::CompilerChecked &&
            capture.bytes->sha256() == capture.model.compiler_patch_set_sha256 &&
            capture.bytes->image_sha256() == capture.model.original_image_sha256,
            "Weak consumer lost its source-bound compiler capture");
        testing::storage_compiler_need(detail::export_bytes(image, capture.bytes, Rva{0x1024}, 4, nullptr) ==
            image.read(Rva{0x1024}, 4), "Equal-byte weak context read a different source");
        const auto context = detail::weak_externals_for_context(equal, image);
        testing::storage_compiler_need(context.byte_basis == WeakByteBasis::CompilerChecked,
            "Equal-byte weak image consumer did not receive checked facts");
        const std::string prefix = ordinary ? "ordinary-" : "weak-";
        emit_case(prefix + "equal", equal, image, true, true);
        auto changed = fixture(image, ordinary);
        changed.references[1].addend = 22;
        if (!ordinary) {
            auto j = nlohmann::json::parse(changed.extra_tables[1].rows[1][5]);
            j["addend"] = 22; changed.extra_tables[1].rows[1][5] = j.dump();
        }
        testing::storage_compiler_patch(changed, 0x1024, 4,
            testing::storage_compiler_word(image.image_base() + 0x1016));
        testing::storage_compiler_need(weak_externals(changed).byte_basis == WeakByteBasis::CompilerPending, "Changed weak metadata lost its pending basis");
        verify(changed, image);
        testing::storage_compiler_need(detail::weak_externals_for_context(changed, image).byte_basis ==
            WeakByteBasis::CompilerChecked, "Changed weak context lacks checked compiler facts");
        emit_case(prefix + "changed", changed, image, true, true);
        testing::storage_compiler_need(changed.references[1].observed_target == Rva{0x1010}, "Compiler proof changed raw observation");
        auto stale = changed; stale.references[1].observed_target = Rva{0x1016};
        emit_case(prefix + "stale-observation", stale, image, false, true);
        testing::storage_compiler_refuses([&] { verify(stale, image); }, "saved original");
        auto unknown = fixture(image, ordinary);
        testing::storage_compiler_patch(unknown, 0x1024, 1, std::nullopt);
        emit_case(prefix + "unknown", unknown, image, false, true);
        testing::storage_compiler_refuses([&] { verify(unknown, image); }, "unknown preimage");
        auto wrong = fixture(image, ordinary);
        testing::storage_compiler_patch(wrong, 0x1024, 4,
            testing::storage_compiler_word(image.image_base() + 0x1017));
        testing::storage_compiler_refuses([&] { verify(wrong, image); }, "compiler/current");
        emit_case(prefix + "wrong-value", wrong, image, false, true);
        auto header = fixture(image, ordinary);
        testing::storage_compiler_patch(header, 0, 1, std::nullopt);
        verify(header, image);
        emit_case(prefix + "unknown-header", header, image, true, true);
        validate_structure(equal);
        const auto model = ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(equal)));
        const auto source = detail::capture_compiler_proof_bytes(model, image);
        NativeTaskControl quiet; quiet.progress = [](const auto&) { throw std::runtime_error("Borrowed observer invoked"); };
        const auto retained = detail::weak_externals_with_bytes(model, image, source, {}, 128u * 1024 * 1024, &quiet);
        testing::storage_compiler_need(retained.declarations.size() == 1 && model.work_stats().legacy_materializations == 0,
            "Retained weak compiler proof flattened the project");
        testing::storage_compiler_refuses([&] {
            (void)detail::weak_externals_with_bytes(model, image, source, {}, 0);
        }, "working-byte");
        testing::storage_compiler_refuses([&] {
            (void)detail::weak_externals_with_bytes(model, image, {});
        }, "requires the compiler bytes already read");
        {
            auto different = testing::lifecycle_switch_bytes(); different.at(0x230) ^= std::byte{1};
            const auto wrong_image = parse_pe(std::move(different));
            testing::storage_compiler_refuses([&] {
                (void)detail::weak_externals_with_bytes(model, wrong_image, source);
            }, "image identity");
            auto wrong_project = equal; wrong_project.image.sha256 = wrong_image.sha256();
            const auto wrong_source = detail::capture_compiler_proof_bytes(wrong_project, wrong_image);
            testing::storage_compiler_need(bool(wrong_source), "Missing wrong-source control");
            testing::storage_compiler_refuses([&] {
                (void)detail::weak_externals_with_bytes(model, image, wrong_source);
            }, "image identity");
            WeakModelLimits lower; lower.declarations = 0;
            testing::storage_compiler_refuses([&] {
                (void)detail::weak_externals_with_bytes(model, image, source, lower);
            }, "declaration limit");
        }
        std::stop_source stop; stop.request_stop(); NativeTaskControl cancelled; cancelled.stop_token = stop.get_token();
        bool caught = false;
        try { (void)detail::weak_externals_with_bytes(model, image, source, {}, 128u * 1024 * 1024, &cancelled); }
        catch (const TaskCancelled&) { caught = true; }
        testing::storage_compiler_need(caught, "Weak compiler predicate ignored cancellation");
        const auto changed_source = detail::capture_compiler_proof_bytes(changed, image);
        testing::storage_compiler_need(bool(changed_source), "Missing changed compiler capture");
        detail::validate_compiler_proof_basis(changed, *changed_source, nullptr);
        // Opening exact weak versions never admits unknown versions or replicas.
        for (const auto kind : {"weak-reference-v99", "replicated-definition-v1"}) {
            auto unsupported = changed;
            unsupported.extra_tables.push_back({"evidence/unreplayed.csv", metadata_schema(MetadataKind::Evidence).header,
                {{"reserved-control", kind, "function", "weak-source", "1", "{}"}}});
            testing::storage_compiler_refuses([&] {
                detail::validate_compiler_proof_basis(unsupported, *changed_source, nullptr);
            }, "post-link-proof-basis");
        }
    }
    {
        auto bytes = testing::lifecycle_switch_bytes();
        testing::put32(bytes, 0x224, 4);
        const auto fixed_image = parse_pe(std::move(bytes));
        auto p = fixture(fixed_image, true);
        p.required_features["absolute-references"] = 1;
        ProjectSymbol fixed; fixed.id = "fixed"; fixed.name = "__except_list";
        fixed.kind = SymbolKind::Data; fixed.binding = SymbolBinding::External; fixed.absolute_value = 0;
        p.symbols.push_back(std::move(fixed));
        auto& field = p.references[1]; field.target_id = "fixed"; field.addend = 0;
        field.observed_target.reset(); field.observed_absolute_value = 4;
        testing::storage_compiler_patch(p, 0x1024, 4, testing::storage_compiler_word(0));
        testing::storage_compiler_need(weak_externals(p).byte_basis == WeakByteBasis::CompilerPending, "Changed weak metadata lost its pending basis");
        verify(p, fixed_image);
        emit_case("absolute-changed", p, fixed_image, true, true);
        p.references[1].observed_absolute_value = 0;
        emit_case("absolute-stale", p, fixed_image, false, true);
        testing::storage_compiler_refuses([&] { verify(p, fixed_image); }, "saved original");
    }
    {
        auto bytes = testing::lifecycle_switch_bytes();
        testing::put32(bytes, 0x224, static_cast<std::uint32_t>(0x1010 - 0x1028));
        const auto relative = parse_pe(std::move(bytes));
        auto p = fixture(relative); p.references[1].kind = RelocationKind::Rel32;
        testing::storage_compiler_need(weak_externals(p).projections.size() == 1, "Raw relative control invalid");
        p.references[1].addend = 22;
        auto j = nlohmann::json::parse(p.extra_tables[1].rows[1][5]);
        j["addend"] = 22; p.extra_tables[1].rows[1][5] = j.dump();
        testing::storage_compiler_patch(p, 0x1024, 4,
            testing::storage_compiler_word(static_cast<std::uint32_t>(0x1016 - 0x1028)));
        verify(p, relative);
        emit_case("relative-changed", p, relative, true, true);
        p.references[1].observed_target = Rva{0x1016};
        emit_case("relative-stale", p, relative, false, true);
        testing::storage_compiler_refuses([&] { verify(p, relative); }, "saved original");
    }
    {
        auto bytes = testing::lifecycle_switch_bytes(); bytes.resize(16u * 1024 * 1024);
        const auto large = parse_pe(std::move(bytes));
        auto p = fixture(large); testing::storage_compiler_patch(p, 0, 1, std::nullopt);
        const auto source = detail::capture_compiler_proof_bytes(p, large);
        testing::storage_compiler_need(bool(source), "Missing large fixture source");
        benchmark::begin_allocations();
        const auto checked = detail::weak_externals_with_bytes(p, large, source);
        const auto traffic = benchmark::end_allocations();
        testing::storage_compiler_need(checked.projections.size() == 1 && traffic.largest_request < 1024 * 1024,
            "Weak compiler predicate cloned its PE or complete project");
    }
    {
        auto equal = fixture(image);
        testing::storage_compiler_patch(equal, 0x1024, 4, image.read(Rva{0x1024}, 4));
        for (auto name : {"scope", "name-cycle", "search", "duplicate", "version", "addend"}) {
            auto p = equal;
            auto& rows = p.extra_tables[1].rows;
            auto declaration = nlohmann::json::parse(rows[0][5]);
            auto expression = nlohmann::json::parse(rows[1][5]);
            const std::string_view selected = name;
            if (selected == "scope") declaration["unit"] = "missing";
            if (selected == "name-cycle") declaration["name"] = "_switch";
            if (selected == "search") declaration["search"] = 0;
            if (selected == "addend") expression["addend"] = std::int64_t{INT32_MAX} + 1;
            rows[0][5] = declaration.dump(); rows[1][5] = expression.dump();
            if (selected == "duplicate") { auto row = rows[1]; row[0] = "expression-copy"; rows.push_back(std::move(row)); }
            if (selected == "version") rows[1][1] = "weak-reference-v9";
            emit_case("bad-" + std::string(selected), p, image, false, false);
        }
    }
    std::cout << "Weak compiler fields, exact version admission and reserved-family controls passed\n";
}
}
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            // The workflow script reads the proposals the controls write under NEW_DIRECTORY.
            testing::storage_compiler_need(argc == 3 && std::string_view(argv[1]) == "--emit", "Use --emit NEW_DIRECTORY");
            evidence_root = argv[2];
            testing::storage_compiler_need(std::filesystem::create_directory(evidence_root), "Need a new weak proposal root");
            controls();
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"controls", controls},
    });
}
