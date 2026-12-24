#include "diff_image_comparison_cache.hpp"
#include "diff_image_comparison_pool.hpp"
#include <mutex>
#include "diff_image_mode.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_record_fixture.hpp"
#include "revision_editor.hpp"
#include "diff_test_signatures.hpp"
#include <chrono>
#include <functional>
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
d::SymbolInput code(unsigned immediate = 1)
{
    d::SymbolInput v;
    v.name = "Entry";
    v.native_symbol = "entry";
    v.native_owner = "code";
    v.native_unit = "u";
    v.address = 0x401000;
    v.size = 6;
    v.extent_source = d::ExtentSource::Mapping;
    v.bytes = {std::byte{0xb8}, std::byte(immediate), std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xc3}};
    return v;
}
void keys()
{
    auto rich = code();
    d::Reference r;
    r.target_name = "Target";
    r.offset = 1;
    r.type = 6;
    r.addend = -1;
    r.target_storage = d::Storage::Data;
    r.target_address = 0x402000;
    r.target_value_hash = "value";
    r.local_target_offset = 4;
    r.native_id = "ref";
    r.native_target = "target";
    r.target_absolute_value = 7;
    r.coff_target_location = d::Location::Defined;
    r.native_ordinary_override = "choice";
    r.weak_target = d::WeakReferenceContract{"Fallback", 2, 32, 2, d::Location::Defined, d::Storage::Data, 9, false};
    rich.references = {r};
    rich.diagnostics = {"note"};
    rich.annotations = {"annotation"};
    rich.storage_ranges = {{0, 1, d::StorageRangeKind::Data}};
    rich.unreachable_filler = {{1, 1}};
    rich.section_name = ".text";
    d::DebugDataType type;
    type.type_name = "Record";
    type.size = 6;
    type.fields = {{"field", "int", 0, 4, 1, 2, 0x1000, d::DebugValueKind::SignedInteger}};
    type.nested_fields = type.fields;
    rich.debug_type = type;
    d::CompareOptions options;
    options.row_limit = 0;
    const auto baseline = d::image_comparison_key("unit", "evidence", rich, rich, options);
    std::vector<std::function<void(d::SymbolInput&)>> changes{
        [](auto& x) { x.name += "x"; },
        [](auto& x) { x.native_symbol += "x"; },
        [](auto& x) { x.native_owner += "x"; },
        [](auto& x) { x.native_member = "m"; },
        [](auto& x) { x.native_emission = "e"; },
        [](auto& x) { x.native_unit += "x"; },
        [](auto& x) { x.storage = d::Storage::Data; },
        [](auto& x) { ++x.address; },
        [](auto& x) { ++x.size; },
        [](auto& x) { x.extent_source = d::ExtentSource::Unknown; },
        [](auto& x) { x.bytes[1] = std::byte{2}; },
        [](auto& x) { x.diagnostics[0] += "x"; },
        [](auto& x) { x.annotations[0] += "x"; },
        [](auto& x) { x.storage_ranges[0].offset++; },
        [](auto& x) { x.storage_ranges[0].size++; },
        [](auto& x) { x.storage_ranges[0].kind = d::StorageRangeKind::Padding; },
        [](auto& x) { x.unreachable_filler[0].offset++; },
        [](auto& x) { x.unreachable_filler[0].size++; },
        [](auto& x) { x.pending_masks = true; },
        [](auto& x) { x.section_name += "$x"; },
        [](auto& x) { x.grouped_sections_reviewed = true; },
        [](auto& x) { x.references[0].offset++; },
        [](auto& x) { x.references[0].type++; },
        [](auto& x) { x.references[0].width++; },
        [](auto& x) { x.references[0].coff_section_target = true; },
        [](auto& x) { x.references[0].target_name += "x"; },
        [](auto& x) { x.references[0].addend++; },
        [](auto& x) { x.references[0].target_storage.reset(); },
        [](auto& x) { x.references[0].target_address.reset(); },
        [](auto& x) { x.references[0].target_value_hash.reset(); },
        [](auto& x) { x.references[0].local_target_offset.reset(); },
        [](auto& x) { x.references[0].state = d::ReferenceState::Rejected; },
        [](auto& x) { x.references[0].native_id += "x"; },
        [](auto& x) { x.references[0].native_target += "x"; },
        [](auto& x) { x.references[0].target_absolute_value.reset(); },
        [](auto& x) { x.references[0].coff_target_location.reset(); },
        [](auto& x) { x.references[0].coff_undefined_external = true; },
        [](auto& x) { x.references[0].weak_target.reset(); },
        [](auto& x) { x.references[0].native_ordinary_override += "x"; },
        [](auto& x) { x.references[0].recorded_alias = "_alias"; },
        [](auto& x) { x.references[0].other_statics = std::make_shared<const std::vector<diffzilla::StableId>>(1, "symbol"); },
        [](auto& x) { x.references[0].unproved_static = "why"; },
        [](auto& x) { x.references[0].weak_target->fallback_name += "x"; },
        [](auto& x) { x.references[0].weak_target->search++; },
        [](auto& x) { x.references[0].weak_target->fallback_type++; },
        [](auto& x) { x.references[0].weak_target->fallback_storage_class++; },
        [](auto& x) { x.references[0].weak_target->fallback_location = d::Location::Common; },
        [](auto& x) { x.references[0].weak_target->fallback_storage.reset(); },
        [](auto& x) { x.references[0].weak_target->fallback_value.reset(); },
        [](auto& x) { x.references[0].weak_target->fallback_weak = true; },
        [](auto& x) { x.debug_type.reset(); },
        [](auto& x) { x.debug_type->type_index++; },
        [](auto& x) { x.debug_type->size.reset(); },
        [](auto& x) { x.debug_type->type_name += "x"; },
        [](auto& x) { x.debug_type->layout_complete = true; },
        [](auto& x) { x.debug_type->aggregate = true; },
        [](auto& x) { x.debug_type->union_layout = true; },
        [](auto& x) { x.debug_type->layout_diagnostic = "x"; },
        [](auto& x) { x.debug_type->nested_layout_complete = true; },
        [](auto& x) { x.debug_type->nested_layout_diagnostic = "x"; },
        [](auto& x) { x.debug_type->value_kind = d::DebugValueKind::Float64; }};
    for (bool nested : {false, true})
        for (unsigned field = 0; field < 8; ++field)
            changes.push_back([nested, field](auto& x) {
                auto& f = (nested ? x.debug_type->nested_fields : x.debug_type->fields).front();
                switch (field) {
                case 0:
                    f.name += "x";
                    break;
                case 1:
                    f.type_name += "x";
                    break;
                case 2:
                    ++f.offset;
                    break;
                case 3:
                    f.size.reset();
                    break;
                case 4:
                    f.bit_offset.reset();
                    break;
                case 5:
                    f.bit_size.reset();
                    break;
                case 6:
                    ++f.type_index;
                    break;
                case 7:
                    f.value_kind = d::DebugValueKind::Pointer32;
                    break;
                }
            });
    for (const auto& change : changes) {
        auto mutated = rich;
        change(mutated);
        need(d::image_comparison_key("unit", "evidence", mutated, rich, options) != baseline,
             "Target dependency omitted from key");
        need(d::image_comparison_key("unit", "evidence", rich, mutated, options) != baseline,
             "Base dependency omitted from key");
    }
    std::vector<std::function<void(d::CompareOptions&)>> policies{[](auto& o) { o.criteria.name = false; },
                                                                  [](auto& o) { o.criteria.mapped_address = true; },
                                                                  [](auto& o) { o.criteria.data_value = true; },
                                                                  [](auto& o) { o.criteria.addend = false; },
                                                                  [](auto& o) { o.criteria.storage = false; },
                                                                  [](auto& o) { o.criteria.type = false; },
                                                                  [](auto& o) { o.criteria.relax_externals = false; },
                                                                  [](auto& o) { o.padding = d::PaddingPolicy::Report; },
                                                                  [](auto& o) { ++o.instruction_limit; },
                                                                  [](auto& o) { ++o.alignment_cells; },
                                                                  [](auto& o) { ++o.row_limit; },
                                                                  [](auto& o) { o.target_masks = {{1, 1}}; },
                                                                  [](auto& o) { o.base_masks = {{1, 1}}; },
                                                                  [](auto& o) { o.mask_settings_resolved = true; },
                                                                  [](auto& o) { o.toolchain = "msvc6"; },
                                                                  [](auto& o) { o.analyze_data_padding = false; }};
    for (const auto& change : policies) {
        auto o = options;
        change(o);
        need(d::image_comparison_key("unit", "evidence", rich, rich, o) != baseline, "Policy dependency omitted");
    }
    need(d::image_comparison_key("other", "evidence", rich, rich, options) != baseline &&
             d::image_comparison_key("unit", "new-pdb-or-object", rich, rich, options) != baseline,
         "Evidence/unit identity omitted");
    std::cout << "comparison dependency mutations: " << changes.size() * 2 + policies.size() + 2 << "\n";
}
void reuse_and_limits()
{
    d::CompareOptions options;
    options.row_limit = 0;
    auto a = code(), b = code(2);
    d::ImageComparisonCache cache;
    const auto first = cache.compare("u", "object-and-image", a, b, options);
    need(!first.reused && first.value->selected().strict_percent < 100, "First code calculation missing");
    const auto hit = cache.compare("u", "object-and-image", a, b, options);
    need(hit.reused && hit.value == first.value, "Unchanged calculation was not reused");
    const auto expected = d::compare(a, b, options);
    need(testing::diff_test::signature(hit.value->selected()) == testing::diff_test::signature(expected),
         "Cached code differs from fresh calculation");
    d::ImageComparisonCacheLimits small;
    small.bytes = 65536;
    small.unit_bytes = 16000;
    small.entries = 3;
    small.unit_entries = 1;
    small.units = 2;
    d::ImageComparisonCache bounded(small);
    (void)bounded.compare("cold", "e", a, a, options);
    for (unsigned n = 1; n < 16; ++n) {
        auto hot = code(n);
        (void)bounded.compare("hot", "e", hot, a, options);
        need(bounded.compare("cold", "e", a, a, options).reused, "Hot unit evicted unrelated work despite own quota");
        const auto stats = bounded.stats();
        need(stats.bytes <= small.bytes && stats.entries <= 3 && stats.units <= 2, "Cache ledger exceeded bounds");
    }
    (void)bounded.compare("new", "e", a, a, options);
    need(bounded.stats().units <= 2 && bounded.stats().evicted > 0, "Unit count was not bounded");
    const auto large_identity = std::string(65537, 'x');
    const auto before_bypass = cache.stats();
    const auto bypass = cache.compare(large_identity, "e", a, b, options);
    need(!bypass.reused && bypass.value->selected().strict_percent == expected.strict_percent,
         "Cache key refusal changed the calculation");
    need(cache.stats().entries == before_bypass.entries && cache.stats().units == before_bypass.units,
         "Oversized key inserted an invalid cache entry");
    auto incomplete = a;
    incomplete.diagnostics = {"missing bytes"};
    need(!cache.compare("u", "e", incomplete, a, options).reused &&
             !cache.compare("u", "e", incomplete, a, options).reused,
         "Incomplete result was cached");
    std::stop_source stop;
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    control.progress = [&](const auto& p) {
        if (p.phase == "image-comparison-ready")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)cache.compare("survivor", "e", a, a, options, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && cache.compare("survivor", "e", a, a, options).reused,
         "Completed unit work was lost on report cancellation");
    // A callback can finish the same key recursively without corrupting the LRU.
    d::ImageComparisonCache recursive;
    bool entered = false;
    NativeTaskControl nested;
    nested.progress = [&](const auto& p) {
        if (!entered && p.phase != "image-comparison-ready") {
            entered = true;
            (void)recursive.compare("u", "e", a, b, options);
        }
    };
    (void)recursive.compare("u", "e", a, b, options, &nested);
    need(recursive.stats().entries == 1 && recursive.compare("u", "e", a, b, options).reused,
         "Recursive progress duplicated cache entries");
}
void callback_ownership()
{
    d::SymbolInput left;
    left.name = "??_R3Cache@@8";
    left.storage = d::Storage::ReadOnlyData;
    left.size = 32;
    left.extent_source = d::ExtentSource::Inferred;
    left.bytes.resize(32);
    auto right = left;
    right.extent_source = d::ExtentSource::CoffDataAllocation;
    right.debug_type = d::DebugDataType{};
    right.debug_type->size = 16;
    right.bytes[1] = std::byte{2};
    d::CompareOptions options;
    options.toolchain = "msvc6";
    options.row_limit = 0;
    options.mask_settings_resolved = true;
    options.target_masks = {{1, 1}};
    const auto original_left = left, original_right = right;
    const auto original_options = options;
    d::ImageComparisonCache expected_cache, actual_cache;
    const auto expected = expected_cache.compare("owned", "e", left, right, options);
    bool replaced = false;
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "data-record-pair-captured") {
            left = {};
            right = {};
            options.toolchain = "generic";
            options.target_masks = {{0, 32}};
            replaced = true;
        }
    };
    const auto actual = actual_cache.compare("owned", "e", left, right, options, &control);
    need(replaced && actual.value->data && expected.value->data, "Record callback did not exercise owned scopes");
    const auto& a = actual.value->selected();
    const auto& b = expected.value->selected();
    need(testing::diff_test::signature(a) == testing::diff_test::signature(b) &&
             d::scored_result(a).masked == d::scored_result(b).masked,
         "Caller callback changed keyed options");
    need(actual_cache.compare("owned", "e", original_left, original_right, original_options).reused,
         "Record callback stored work under another key");
}
void reports(const fs::path& root)
{
    fs::create_directories(root);
    testing::DiffFixture f(root, true);
    auto raw = read_binary(f.image_path);
    const std::vector<std::byte> body{std::byte{0xb8}, std::byte{2}, std::byte{0},
                                      std::byte{0},    std::byte{0}, std::byte{0xc3}};
    std::copy(body.begin(), body.end(), raw.begin() + 0x210);
    const auto image = parse_pe(raw);
    auto project = f.project;
    project.image.sha256 = image.sha256();
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back(
        {"other-code", "other", project.contributions.front().section_id, Rva{0x1010}, 6, SectionKind::Code, 1});
    project.symbols.push_back(
        {"other-function", "Other", {}, "other-code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 6});
    const auto mapping = root / "two-units";
    save_project_new(project, mapping);
    const auto objects = root / "objects";
    fs::create_directory(objects);
    fs::copy_file(f.object_path, objects / "unit.obj");
    const auto object = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1010}, 1, SectionKind::Code, InitializedData{body}}},
        {{"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6}}, {}));
    testing::PdbDiffFixture::write(objects / "other.obj", object.bytes);
    detail::RevisionEditor editor(load_project_snapshot(mapping));
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.input_cache_bytes = 4 * 1024 * 1024;
    options.comparison_cache = std::make_shared<d::ImageComparisonCache>();
    options.detail_bytes = 4 * 1024 * 1024;
    const auto first = d::image_mode_report(editor.draft(), image, options);
    need(first.comparisons_computed == 2 && first.comparisons_reused == 0, "First unit comparisons missing");
    options.previous_inputs = first.inputs;
    options.reuse_inputs = true;
    const auto priority_parity = [&] {
        auto scheduled = options;
        scheduled.preferred_unit = "unit"; // other.obj sorts first in canonical output.
        scheduled.comparison_cache = std::make_shared<d::ImageComparisonCache>();
        std::mutex starts_mutex;
        std::vector<std::string> starts;
        scheduled.comparison_work = std::make_shared<d::ImageComparisonWorkPool>(
            scheduled.comparison_cache, d::ImageComparisonWorkLimits{},
            [&](auto& cache, const auto& request, const auto* control) {
                {
                    std::lock_guard lock(starts_mutex);
                    starts.push_back(request.unit);
                }
                return cache.compare(request.unit, request.evidence, request.target, request.base, request.options,
                                     control);
            });
        scheduled.comparison_epoch = scheduled.comparison_work->stats().epoch;
        const auto actual = d::image_mode_report(editor.draft(), image, scheduled);
        auto canonical = options;
        canonical.comparison_cache.reset();
        const auto expected = d::image_mode_report(editor.draft(), image, canonical);
        need(actual.json == expected.json && actual.text == expected.text,
             "Selected-unit priority changed canonical report bytes");
        need(starts == std::vector<std::string>{"unit:unit", "unit:other"}, "Selected input was not compared first");
        need(actual.details.size() == expected.details.size() &&
                 actual.details.report_sha256() == expected.details.report_sha256(),
             "Priority changed frozen-detail provenance");
        for (std::size_t n = 0; n < 2; ++n) {
            const auto a = actual.details.find(n), b = expected.details.find(n);
            need(a && b && testing::diff_test::signature(a->target()) == testing::diff_test::signature(b->target()) &&
                     testing::diff_test::signature(a->base()) == testing::diff_test::signature(b->base()) &&
                     a->options().target_masks == b->options().target_masks,
                 "Priority attached a frozen detail to the wrong canonical row");
        }
    };
    priority_parity();
    DiffMask mask;
    mask.id = "priority-mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Synthetic priority-order parity";
    editor.update_diff_configuration("Priority mask", with_diff_mask({}, mask));
    priority_parity();
    need(editor.undo(), "Could not restore unmasked priority fixture");
    const auto check = [&] {
        const auto actual = d::image_mode_report(editor.draft(), image, options);
        auto fresh_options = options;
        fresh_options.comparison_cache.reset();
        fresh_options.reuse_inputs = false;
        const auto fresh = d::image_mode_report(editor.draft(), image, fresh_options);
        need(actual.json == fresh.json && actual.text == fresh.text,
             "Cached whole report differs from full fresh capture");
        need(actual.details.report_sha256() == sha256(actual.json), "Cached detail manifest lost provenance");
        return actual;
    };
    need(check().comparisons_reused == 2, "Unchanged units recomputed");
    SymbolPatch rename;
    rename.name = "_Changed";
    const std::vector<Operation> edit{SymbolOperation{"external", EditMode::Update, rename}};
    need(editor.apply(edit, "Rename referenced data").changed, "Reference rename failed");
    const auto changed = check();
    need(changed.comparisons_computed == 1 && changed.comparisons_reused == 1,
         "Reference dependency did not invalidate only its affected unit");
    need(editor.undo(), "Undo failed");
    need(check().comparisons_reused == 2, "Undo lost valid unit work");
    auto preferences = editor.draft().diff_configuration().preferences();
    preferences.name = false;
    editor.update_diff_configuration("Change policy", with_diff_preferences({}, preferences));
    need(check().comparisons_computed == 2, "Criteria change borrowed stale work");
    need(editor.draft().work_stats().legacy_materializations == 0, "Comparison cache materialized the mapping");
}
void data(const fs::path& root)
{
    testing::DiffRecordFixture f(root);
    const auto model = load_project_read_view(f.root);
    const auto image = load_pe(f.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = f.wide_path;
    options.input_unit = "unit";
    options.comparison_cache = std::make_shared<d::ImageComparisonCache>();
    const auto first = d::image_mode_report(model, image, options);
    const auto hit = d::image_mode_report(model, image, options);
    auto plain = options;
    plain.comparison_cache.reset();
    need(first.comparisons_computed == 1 && hit.comparisons_reused == 1 &&
             hit.json == d::image_mode_report(model, image, plain).json,
         "Record/allocation/unclassified comparison was not reused exactly");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"keys", keys},
        {"reuse_and_limits", reuse_and_limits},
        {"callback_ownership", callback_ownership},
        {"reports", [] { ::diffzilla::test::TempDir root; reports(root.path() / "code"); }},
        {"data", [] { ::diffzilla::test::TempDir root; data(root.path() / "data"); }},
    });
}
