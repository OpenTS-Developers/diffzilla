#include "diff_image_mode.hpp"
#include "diff_image_normalization_cache.hpp"
#include "thread_work_timer.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_fixture.hpp"
#include "diff_latency_fixture.hpp"
#include "diff_image_comparison_cache.hpp"
#include <cmath>
#include "diff_pdb_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "revision_editor.hpp"
#include "project_read_access.hpp"
#include "json.hpp"
#include <atomic>
#include <chrono>
#include <future>
#include <iostream>
#include <cstdlib>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif
#ifdef DIFFZILLA_NORMALIZATION_FAILURE_TESTS
#ifdef _DEBUG
#error Run normalization-cache allocation injection only in Release.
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
struct Fixture {
    testing::DiffFixture f;
    PeImage image;
    d::Object object;
    std::unique_ptr<detail::RevisionEditor> editor;
    fs::path mapping, file;
    explicit Fixture(const fs::path& root)
        : f(root, true), image(load_pe(f.image_path)), object(d::load_coff(f.object_path)),
          mapping(root / "normalization-project"), file(root / "normalization.obj")
    {
        auto bytes = read_binary(f.image_path);
        const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                          std::byte{0},    std::byte{0}, std::byte{0xc3}};
        std::copy(body.begin(), body.end(), bytes.begin() + 0x210);
        std::copy(body.begin(), body.end(), bytes.begin() + 0x220);
        image = parse_pe(bytes);
        testing::PdbDiffFixture::write(f.image_path, bytes);
        auto project = f.project;
        project.image.sha256 = image.sha256();
        project.contributions.front().size = 0x40;
        project.symbols.push_back(
            {"other", "Other", {}, "code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
        project.symbols.push_back(
            {"unused", "KnownUnused", {}, "code", Rva{0x1020}, SymbolBinding::External, SymbolKind::Function, 6});
        project.symbols.push_back({"metadata", "_Metadata"});
        DiffMask mask;
        mask.id = "mask";
        mask.image_sha256 = image.sha256();
        mask.unit = "unit";
        mask.symbol = "entry";
        mask.offset = 0;
        mask.size = 1;
        mask.note = "Synthetic opcode mask";
        project.diff_configuration = with_diff_mask({}, mask);
        save_project_new(project, mapping);
        editor = std::make_unique<detail::RevisionEditor>(load_project_snapshot(mapping));
        const auto emitted = emit_coff(ExportPlan(
            {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 0x26)}}},
            {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
             {"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 16}, 6},
             {"missing", "Missing", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 32}, 6},
             {"external", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}}},
            {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}));
        object = d::parse_coff(emitted.bytes);
        testing::PdbDiffFixture::write(file, emitted.bytes);
    }
    d::ImageModeOptions options() const
    {
        d::ImageModeOptions o;
        o.rebuilt_object = file;
        o.input_unit = "unit";
        o.locate = true;
        o.detail_bytes = 8 * 1024 * 1024;
        o.input_cache_bytes = 4 * 1024 * 1024;
        return o;
    }
    void apply(Operation op)
    {
        need(editor->apply(std::vector<Operation>{std::move(op)}, "Normalization cache fixture edit").changed,
             "Fixture edit failed");
    }
};
void same(const d::ImageModeReport& a, const d::ImageModeReport& b)
{
    need(a.json == b.json && a.text == b.text && a.not_built == b.not_built &&
             a.ownership_disagreements == b.ownership_disagreements,
         "Memoized normalization changed a fresh complete report");
    const auto rows = Json::parse(a.json).at("symbols");
    for (std::size_t n = 0; n < rows.size(); ++n) {
        auto x = a.details.find(n), y = b.details.find(n);
        need(bool(x) == bool(y), "Memoization changed sparse capture availability");
        if (x)
            need(testing::diff_test::signature(x->target()) == testing::diff_test::signature(y->target()) &&
                     testing::diff_test::signature(x->base()) == testing::diff_test::signature(y->base()),
                 "Memoization changed frozen normalized inputs");
    }
}
struct Payload {
    std::shared_ptr<d::ImageNormalizedDefinition> value;
    d::ImageInputDependencies proof;
};
Payload payload(Fixture& f, const ProjectReadView& model)
{
    const auto report = d::image_mode_report(model, f.image, f.options());
    const auto rows = Json::parse(report.json).at("symbols");
    for (std::size_t n = 0; n < rows.size(); ++n)
        if (rows[n].at("name").get_ref<const std::string&>() == "Entry") {
            auto capture = report.details.find(n);
            need(capture.has_value(), "Missing cache fixture payload");
            d::ImageCaptureBuilder one(8 * 1024 * 1024, d::CompareOptions{});
            one.add(0, d::SymbolInput(capture->target()), d::SymbolInput(capture->base()), {});
            Payload p;
            p.value = std::make_shared<d::ImageNormalizedDefinition>();
            p.value->details = one.finish("cache-fixture");
            p.value->definition_index = rows[n].at("base_symbol_index").get<std::size_t>();
            p.value->extent = "mapped";
            p.proof = d::ImageDependencyBuilder::capture_definition(model, f.image, f.object, p.value->definition_index,
                                                                    p.value->details, "unit", 8 * 1024 * 1024);
            need(p.proof.known(), "Cache fixture proof unavailable");
            return p;
        }
    throw std::runtime_error("Missing cache fixture row");
}
[[maybe_unused]] void reports(Fixture& f)
{
    const auto original = f.editor->draft();
    const auto digest = original.digest();
    auto cache = std::make_shared<d::ImageNormalizationCache>();
    auto options = f.options();
    options.normalization_cache = cache;
    options.normalization_epoch = 1;
    options.normalization_revision = 1;
    auto report = d::image_mode_report(original, f.image, options);
    same(report, d::image_mode_report(original, f.image, f.options()));
    need(report.normalizations_computed == 2 && !report.normalizations_reused && cache->stats().entries == 2,
         "First report normalization accounting is wrong");
    const auto document = Json::parse(report.json);
    need(report.not_built == 1 && document.at("summary").at("located").get<unsigned>() > 0 &&
             document.at("masking").at("resolved_own_target_bytes") == 1,
         "Fixture did not exercise current aggregate evidence");
    options.previous_inputs = report.inputs;
    options.reuse_inputs = true;
    options.normalization_revision = 2;
    report = d::image_mode_report(original, f.image, options);
    need(report.normalizations_reused == 2 && !report.normalizations_computed,
         "Unchanged report repeated definition normalization");
    same(report, d::image_mode_report(original, f.image, f.options()));
    RelocationPatch reject;
    reject.state = ReferenceState::Rejected;
    f.apply(RelocationOperation{"field", EditMode::Update, reject});
    options.normalization_revision = 3;
    report = d::image_mode_report(f.editor->draft(), f.image, options);
    need(report.normalizations_reused == 1 && report.normalizations_computed == 1,
         "Changed reference did not preserve the unrelated definition");
    same(report, d::image_mode_report(f.editor->draft(), f.image, f.options()));
    SymbolPatch rename;
    rename.name = "RenamedEntry";
    f.apply(SymbolOperation{"entry", EditMode::Update, rename});
    options.normalization_revision = 4;
    report = d::image_mode_report(f.editor->draft(), f.image, options);
    need(report.normalizations_reused == 1 && !report.normalizations_computed && report.not_built == 2,
         "Changed pairing reused stale aggregate contributions");
    same(report, d::image_mode_report(f.editor->draft(), f.image, f.options()));
    need(f.editor->undo(), "Rename Undo failed");
    options.normalization_revision = 5;
    report = d::image_mode_report(f.editor->draft(), f.image, options);
    same(report, d::image_mode_report(f.editor->draft(), f.image, f.options()));
    need(report.normalizations_reused == 1 && report.normalizations_computed == 1,
         "Undo used a definition from the wrong source");
    const auto current = f.editor->draft();
    cache->retain_for_epoch(2);
    options.normalization_epoch = 2;
    options.normalization_revision = 6;
    need(!cache->rebase(original, 1, 99), "A worker from the previous input epoch regained authority");
    report = d::image_mode_report(current, f.image, options);
    same(report, d::image_mode_report(current, f.image, f.options()));
    need(report.normalizations_reused == 2 && !report.normalizations_computed,
         "A new input epoch discarded unchanged normalized inputs");
    cache->clear(3);
    options.normalization_epoch = 3;
    report = d::image_mode_report(current, f.image, options);
    need(!report.normalizations_reused && report.normalizations_computed == 2,
         "Retired input epoch reused normalizations");
    options.normalization_revision = 1;
    auto older = d::image_mode_report(original, f.image, options);
    same(older, d::image_mode_report(original, f.image, f.options()));
    need(older.normalizations_reused == 1 && older.normalizations_computed == 1 &&
             detail::ProjectReadAccess::same_source(cache->source(), current),
         "Older work changed normalization source authority");
    options.normalization_revision = 7;
    report = d::image_mode_report(current, f.image, options);
    need(report.normalizations_reused == 2 && !report.normalizations_computed,
         "Older work replaced a newer changed definition");
    same(report, d::image_mode_report(current, f.image, f.options()));
    // Masks and comparison policy are applied after the reusable normalization.
    options.normalization_revision = 8;
    options.masks = false;
    DiffPreferences preferences;
    preferences.name = false;
    options.preferences = preferences;
    report = d::image_mode_report(current, f.image, options);
    need(report.normalizations_reused == 2 && !report.normalizations_computed,
         "Policy-only changes repeated normalized inputs");
    auto changed_policy = f.options();
    changed_policy.masks = false;
    changed_policy.preferences = preferences;
    same(report, d::image_mode_report(current, f.image, changed_policy));
    options.normalization_revision = 9;
    options.masks.reset();
    options.preferences.reset();
    report = d::image_mode_report(current, f.image, options);
    need(report.normalizations_reused == 2 && !report.normalizations_computed,
         "Restoring policy repeated normalized inputs");
    same(report, d::image_mode_report(current, f.image, f.options()));
    d::ImageNormalizationCacheLimits limits;
    limits.bytes = 4096;
    limits.unit_bytes = 4096;
    options.normalization_cache = std::make_shared<d::ImageNormalizationCache>(limits);
    options.normalization_revision = 1;
    auto refused = d::image_mode_report(current, f.image, options);
    same(refused, report);
    need(refused.normalizations_computed == 2 && !options.normalization_cache->stats().entries,
         "Cache budget refusal narrowed the complete report");
    need(load_project_snapshot(f.mapping).project().digest == digest &&
             current.work_stats().legacy_materializations == 0,
         "Normalization reuse mutated/materialized metadata");
    need(f.editor->undo(), "Reference Undo failed");
}
[[maybe_unused]] void admission(Fixture& f)
{
    const auto model = f.editor->draft();
    auto p = payload(f, model);
    d::ImageNormalizationCache cache;
    need(cache.rebase(model, 1, 1) && cache.put("unit", "a", p.value, p.proof, 1, 1),
         "Cache cannot admit a verified definition");
    p.value->extent = "inferred";
    p.value->observed_json = "mutated";
    auto sealed = cache.find("unit", "a", model, 1, 1);
    need(sealed && sealed->extent == "mapped" && sealed->observed_json.empty(),
         "Mutable public record changed retained normalization");
    bool invalid = false;
    try {
        (void)cache.rebase(model, 1, 0);
    } catch (const ValidationError&) {
        invalid = true;
    }
    need(invalid, "Cache accepted a zero request revision");
}
[[maybe_unused]] void retirement(Fixture& f)
{
    using namespace std::chrono_literals;
    const auto before = f.editor->draft();
    auto p = payload(f, before);
    d::ImageNormalizationCache cache;
    need(cache.rebase(before, 1, 1) && cache.put("unit", "a", p.value, p.proof, 1, 1), "Retirement fixture failed");
    SymbolPatch edit;
    edit.name = "_ChangedMetadata";
    f.apply(SymbolOperation{"metadata", EditMode::Update, edit});
    const auto after = f.editor->draft();
    std::promise<void> entered, release;
    auto ready = entered.get_future();
    auto gate = release.get_future().share();
    std::atomic_bool first = false;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        if (!first.exchange(true)) {
            entered.set_value();
            gate.wait();
        }
    };
    auto pending = std::async(std::launch::async, [&] { return cache.rebase(after, 1, 2, &control); });
    if (ready.wait_for(5s) != std::future_status::ready) {
        release.set_value();
        pending.wait();
        throw std::runtime_error("Rebase did not expose its controlled progress boundary");
    }
    cache.clear(2);
    release.set_value();
    need(!pending.get() && !cache.source().valid() && !cache.stats().entries,
         "Retired staged rebase resurrected cached source");
    need(cache.rebase(after, 2, 1) && !cache.put("unit", "stale", p.value, p.proof, 1, 2),
         "Older result replaced the retired input epoch");
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)cache.find("unit", "a", after, 2, 1, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Normalization cache ignored cancellation");
    need(f.editor->undo(), "Retirement fixture Undo failed");
}
[[maybe_unused]] void bounds(Fixture& f)
{
    const auto model = f.editor->draft();
    const auto p = payload(f, model);
    d::ImageNormalizationCacheLimits limits;
    limits.bytes = 1024 * 1024;
    limits.unit_bytes = 1024 * 1024;
    limits.entries = 2;
    limits.unit_entries = 1;
    limits.units = 1;
    d::ImageNormalizationCache cache(limits);
    need(cache.rebase(model, 1, 1), "Bounded cache source refused");
    need(cache.put("u1", "a", p.value, p.proof, 1, 1) && cache.put("u1", "b", p.value, p.proof, 1, 1),
         "Unit bounded cache put failed");
    need(!cache.find("u1", "a", model, 1, 1) && cache.find("u1", "b", model, 1, 1), "Per-unit entry eviction failed");
    need(cache.put("u2", "c", p.value, p.proof, 1, 1) && cache.stats().entries == 1 && cache.stats().units == 1,
         "Unit-count eviction failed");
    need(!cache.find("u1", "b", model, 1, 1) && cache.find("u2", "c", model, 1, 1), "Eviction retained the wrong unit");
    cache.clear(1);
    need(!cache.rebase(model, 1, 1) && cache.rebase(model, 1, 2), "Clear did not retire current request authority");
}
[[maybe_unused]] void lru(Fixture& f)
{
    const auto model = f.editor->draft();
    const auto p = payload(f, model);
    d::ImageNormalizationCacheLimits limits;
    limits.entries = 4;
    limits.unit_entries = 4;
    d::ImageNormalizationCache sizing(limits);
    need(sizing.rebase(model, 1, 1) && sizing.put("u1", "a", p.value, p.proof, 1, 1), "LRU sizing failed");
    const auto charge = sizing.stats().bytes;
    limits.unit_bytes = 2 * charge;
    d::ImageNormalizationCache cache(limits);
    const auto put = [&](const char* unit, const char* key) { return cache.put(unit, key, p.value, p.proof, 1, 1); };
    const auto find = [&](const char* unit, const char* key) { return cache.find(unit, key, model, 1, 1); };
    need(cache.rebase(model, 1, 1) && put("u1", "a") && put("u2", "a") && put("u1", "b") && put("u2", "b"),
         "LRU setup failed");
    need(find("u1", "a") && put("u1", "c") && !find("u1", "b"), "Unit byte limit did not evict the unit's LRU entry");
    need(find("u2", "a") && put("u3", "a") && !find("u2", "b"), "Global entry limit did not evict the global LRU entry");
    need(put("u1", "a") && put("u1", "d") && !find("u1", "c") && find("u1", "a"),
         "Replacing a key did not refresh its position in both lists");
    const auto stats = cache.stats();
    need(stats.entries == 4 && stats.units == 3 && stats.evicted == 3 && stats.bytes == 4 * charge,
         "LRU eviction changed cache accounting");

    SymbolPatch edit;
    edit.name = "_RenamedMetadata";
    f.apply(SymbolOperation{"metadata", EditMode::Update, edit});
    const auto after = f.editor->draft();
    need(cache.rebase(after, 1, 2) && cache.stats().entries == 4, "Rebase lost unchanged LRU entries");
    const auto updated = payload(f, after);
    need(cache.put("u3", "b", updated.value, updated.proof, 1, 2) &&
             !cache.find("u2", "a", after, 1, 2) && cache.find("u1", "a", after, 1, 2),
         "Rebase changed the global recency order");
    need(f.editor->undo(), "LRU edit Undo failed");
}
[[maybe_unused]] void eviction_work(Fixture& f)
{
    const auto model = f.editor->draft();
    const auto p = payload(f, model);
    const auto measure = [&](unsigned other_units) {
        d::ImageNormalizationCacheLimits limits;
        limits.bytes = 256 * 1024 * 1024;
        limits.unit_entries = 1;
        limits.units = 8192;
        d::ImageNormalizationCache cache(limits);
        need(cache.rebase(model, 1, 1), "Eviction work setup failed");
        for (unsigned n = 0; n < other_units; ++n)
            need(cache.put("unit" + std::to_string(n), "a", p.value, p.proof, 1, 1), "Eviction work fill failed");
        need(cache.stats().entries == other_units, "Eviction work fixture ran out of cache space");
        testing::ThreadWorkTimer timer;
        for (unsigned n = 0; n < 8192; ++n)
            need(cache.put("hot", n % 2 ? "a" : "b", p.value, p.proof, 1, 1), "Eviction work put failed");
        return timer.elapsed();
    };
    const auto small = measure(16), large = measure(4096);
    need(large < 4 * small + 50, "Per-unit eviction work grew with the number of unrelated cache entries");
}
[[maybe_unused]] void run_latency(const fs::path& root)
{
    fs::create_directory(root);
    const auto seed = testing::make_diff_latency_fixture(root, true);
    auto bytes = read_binary(seed.image);
    const auto initial = load_pe(seed.image);
    const std::vector<std::byte> body{std::byte{0xa1}, std::byte{0}, std::byte{0x30},
                                      std::byte{0x40}, std::byte{0}, std::byte{0xc3}};
    const auto offset = initial.file_offset(Rva{0x1800}, body.size());
    need(offset.has_value(), "Latency fixture cannot place its second function");
    std::copy(body.begin(), body.end(), bytes.begin() + *offset);
    const auto image = parse_pe(bytes);
    testing::PdbDiffFixture::write(seed.image, bytes);
    auto project = load_project_snapshot(seed.project).project();
    project.image.sha256 = image.sha256();
    project.contributions.at(0).size = 0x806;
    project.symbols.push_back(
        {"changed", "Changed", {}, "code", Rva{0x1800}, SymbolBinding::External, SymbolKind::Function, 6});
    project.references.push_back({"changed-field", "code", Rva{0x1801}, RelocationKind::Dir32, "s0", 0, Rva{0x3000}});
    const auto mapping = root / "two-functions";
    save_project_new(project, mapping);
    const auto emitted = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 0x806)}}},
        {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0},
          project.symbols.at(0).size},
         {"changed", "Changed", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0x800}, 6},
         {"value", "_s0", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x3000}}, {}}},
        {{"field", "code", 1, RelocationKind::Dir32, "value", 0},
         {"changed-field", "code", 0x801, RelocationKind::Dir32, "value", 0}}));
    const auto object = root / "two-functions.obj";
    testing::PdbDiffFixture::write(object, emitted.bytes);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    const auto digest = editor.draft().digest();
    d::ImageModeOptions options;
    options.rebuilt_object = object;
    options.input_unit = "unit";
    options.detail_bytes = 16 * 1024 * 1024;
    options.input_cache_bytes = 4 * 1024 * 1024;
    options.normalization_cache = std::make_shared<d::ImageNormalizationCache>();
    options.normalization_epoch = 1;
    options.normalization_revision = 1;
    options.comparison_cache = std::make_shared<d::ImageComparisonCache>();
    auto report = d::image_mode_report(editor.draft(), image, options);
    options.previous_inputs = report.inputs;
    options.reuse_inputs = true;
    std::vector<double> samples;
    for (unsigned n = 0; n < 8; ++n) {
        // Session uses this native replacement primitive for reference decisions.
        // The generic operation dispatcher deliberately uses its legacy adapter
        // for relocation edits and is not the GUI edit path measured here.
        std::optional<ProjectReference> replacement;
        for (const auto& field : editor.draft().references())
            if (field.id == "changed-field") {
                replacement = field;
                break;
            }
        need(replacement.has_value(), "Latency reference disappeared");
        replacement->state = n % 2 ? ReferenceState::Accepted : ReferenceState::Rejected;
        need(editor.replace_references("Edit compared latency function", {std::move(*replacement)}),
             "Latency reference edit failed");
        options.normalization_revision = n + 2;
        const auto materialized = editor.draft().work_stats().legacy_materializations;
        const auto started = std::chrono::steady_clock::now();
        report = d::image_mode_report(editor.draft(), image, options);
        need(editor.draft().work_stats().legacy_materializations == materialized,
             "Current report materialized its mapping");
        samples.push_back(
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count());
        need(report.normalizations_reused == 1 && report.normalizations_computed == 1,
             "Large current report repeated its unaffected 2000-instruction normalization");
    }
    auto fresh = options;
    fresh.normalization_cache.reset();
    fresh.normalization_epoch.reset();
    fresh.normalization_revision.reset();
    fresh.comparison_cache.reset();
    same(report, d::image_mode_report(editor.draft(), image, fresh));
    for (unsigned n = 0; n < 8; ++n)
        need(editor.undo(), "Latency fixture Undo failed");
    need(editor.draft().work_stats().legacy_materializations == 0 && editor.work().materializations == 0 &&
             editor.work().native_applies == 8 && editor.work().native_replays == 8 &&
             load_project_snapshot(mapping).project().digest == digest,
         "Large normalization reuse mutated/materialized metadata");
    std::ranges::sort(samples);
    std::cout << Json{{"schema", "diffzilla.image-normalization-report-latency"},
                      {"schema_version", 1},
                      {"symbols", 20002},
                      {"references", 100002},
                      {"stable_instructions", 2000},
                      {"changed_functions", 1},
                      {"editor_materializations", editor.work().materializations},
                      {"editor_native_applies", editor.work().native_applies},
                      {"editor_native_replays", editor.work().native_replays},
                      {"normalizations_reused_per_report", 1},
                      {"normalizations_computed_per_report", 1},
                      {"samples_ms", samples},
                      {"p95_ms", samples[static_cast<std::size_t>(std::ceil(samples.size() * 0.95)) - 1]},
                      {"maximum_ms", samples.back()},
                      {"gate_active", false},
                      {"scope", "Whole current image report after compared-reference edits; includes global findings "
                                "and JSON/text, excludes edit/setup/GUI"}}
                     .dump(2)
              << '\n';
}
#ifdef DIFFZILLA_NORMALIZATION_FAILURE_TESTS
void faults(Fixture& f)
{
    using namespace diffzilla::benchmark;
    const auto model = f.editor->draft();
    const auto p = payload(f, model);
    const auto digest = model.digest();
    const auto bytes = read_binary(f.file);
    const auto stable = [&] {
        need(read_binary(f.file) == bytes && load_project_snapshot(f.mapping).project().digest == digest &&
                 model.work_stats().legacy_materializations == 0,
             "Cache fault mutated its source");
    };
    const auto put = [&](d::ImageNormalizationCache& cache) { return cache.put("unit", "a", p.value, p.proof, 1, 1); };
    d::ImageNormalizationCache measured;
    need(measured.rebase(model, 1, 1), "Fault source failed");
    begin_allocations();
    need(put(measured), "Fault put baseline failed");
    const auto count = end_allocations().calls;
    std::cout << "normalization put: " << count << " positions\n";
    for (std::uint64_t n = 0; n < count; ++n) {
        d::ImageNormalizationCache cache;
        need(cache.rebase(model, 1, 1), "Fault reset failed");
        fail_allocation_after(n);
        try {
            (void)put(cache);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Put fault did not execute");
        need(cache.stats().entries <= 1 && cache.stats().bytes <= cache.limits().bytes,
             "Put fault damaged cache accounting");
        need(put(cache) && cache.find("unit", "a", model, 1, 1), "Put retry failed");
        stable();
    }
    SymbolPatch edit;
    edit.name = "_ChangedMetadata";
    f.apply(SymbolOperation{"metadata", EditMode::Update, edit});
    const auto after = f.editor->draft();
    d::ImageNormalizationCache rebasing;
    need(rebasing.rebase(model, 1, 1) && put(rebasing), "Rebase setup failed");
    begin_allocations();
    need(rebasing.rebase(after, 1, 2), "Rebase baseline failed");
    const auto rebase_count = end_allocations().calls;
    std::cout << "normalization rebase: " << rebase_count << " positions\n";
    for (std::uint64_t n = 0; n < rebase_count; ++n) {
        d::ImageNormalizationCache cache;
        need(cache.rebase(model, 1, 1) && put(cache), "Rebase fault reset failed");
        fail_allocation_after(n);
        try {
            (void)cache.rebase(after, 1, 2);
        } catch (const std::bad_alloc&) {
        }
        const auto triggered = end_allocation_failure();
        need(triggered, "Rebase fault did not execute");
        need(cache.rebase(after, 1, 2) && cache.find("unit", "a", after, 1, 2),
             "Rebase retry failed or lost stable work");
        stable();
    }
    need(f.editor->undo(), "Fault edit Undo failed");
    stable();
}
#endif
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
    const auto root =
        fs::temp_directory_path() /
        ("diffzilla-normalization-cache-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path p;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(p, ec);
        }
    } cleanup{root};
    try {
        fs::create_directory(root);
        if (argc == 2 && std::string_view(argv[1]) == "--benchmark") {
            run_latency(root / "large");
            Fixture f(root);
            eviction_work(f);
            return 0;
        }
        need(argc == 1, "Normalization test accepts only --benchmark");
        Fixture f(root);
#ifdef DIFFZILLA_NORMALIZATION_FAILURE_TESTS
        faults(f);
#else
        reports(f);
        admission(f);
        retirement(f);
        bounds(f);
        lru(f);
#endif
        std::cout << "diff_image_normalization_tests: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
