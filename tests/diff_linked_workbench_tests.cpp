#include "diff_linked_workbench.hpp"
#include "diff_pe_imports_fixture.hpp"
#include "pe_resources_fixture.hpp"
#include "diff_linked_json.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_report_project.hpp"
#include "diff_linked_original_cache.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diffzilla/edit.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
void write(const fs::path& path, std::string_view bytes)
{
    std::ofstream stream(path, std::ios::binary);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool caught = false;
    try {
        work();
    } catch (const ValidationError&) {
        caught = true;
    }
    need(caught, "Expected capture refusal");
}
// The linked window's score has to agree with the report's when padding is left out.
void the_selected_score_leaves_padding_out(const fs::path& root)
{
    const auto fixture = root / "padding";
    testing::emit_link_symbol_fixture(fixture, 32);
    // Bss is mapped at half its rebuilt size, and aligned so that the rest can only be padding.
    auto object = read_binary(fixture / "unit.obj");
    const auto parsed = d::parse_coff(object);
    const auto bss = std::ranges::find(parsed.sections(), ".bss", &d::Section::name);
    need(bss != parsed.sections().end(), "The fixture has no .bss");
    const auto optional = std::to_integer<std::uint32_t>(object[16]) | std::to_integer<std::uint32_t>(object[17]) << 8;
    const auto flags = 20 + optional + 40 * static_cast<std::uint32_t>(bss - parsed.sections().begin()) + 36;
    object[flags + 2] = (object[flags + 2] & std::byte{0x0f}) | std::byte{0x70};
    write(fixture / "unit.obj", {reinterpret_cast<const char*>(object.data()), object.size()});
    const auto model = load_project_read_view(fixture / "project");
    const auto source = d::capture_linked_workbench(load_pe(fixture / "original.exe"),
                                                    {fixture / "linked.exe", fixture / "linked.map", fixture / "inputs.json"});
    const auto selected = d::compare_selected_linked_symbol(model, source.original(), source.image(), *source.objects(), "unit",
                                                            "bss", "unit", {}, model.diff_configuration(), {}, 256, {}, &source,
                                                            nullptr, {}, true);
    need(selected.available && selected.base.input.size == 32 && !selected.result.extent_confirmed && d::strict_score(selected.result) == 100,
         "The selected comparison counted padding the report leaves out");
}
// A refresh takes each symbol's original side from the cache, and the report is the one a full run gives.
void the_original_cache_gives_the_full_report(const fs::path& root)
{
    const auto fixture = root / "cache";
    testing::emit_link_symbol_fixture(fixture);
    const auto model = load_project_read_view(fixture / "project");
    const auto original = load_pe(fixture / "original.exe");
    const d::LinkedWorkbenchPaths paths{fixture / "linked.exe", fixture / "linked.map", fixture / "inputs.json"};
    const auto source = d::capture_linked_workbench(original, paths);
    d::ProjectReportOptions options;
    options.linked_source = *source.project_source();
    const auto full = d::project_report(model, source.original(), options);
    need(!full.original_reused && !full.original_read, "A report without a cache counted cached reads");
    auto cached = options;
    cached.original_cache = std::make_shared<d::LinkedOriginalCache>();
    const auto first = d::project_report(model, source.original(), cached);
    need(first.json == full.json && first.text == full.text, "Filling the cache changed the report");
    need(!first.original_reused && first.original_read, "An empty cache gave a symbol's original side");
    // A new capture of the build outputs, as a refresh makes, reads the same original.
    const auto again = d::capture_linked_workbench(original, paths);
    cached.linked_source = *again.project_source();
    cached.check_original_cache = true;
    const auto second = d::project_report(model, again.original(), cached);
    need(second.json == full.json && second.text == full.text, "The cache changed the report");
    need(second.original_reused == first.original_read && !second.original_read,
         "A refresh with the same mapping read the original again");
    // Other limits for reading the original, or another revision of the mapping, read it again.
    auto limits = cached;
    limits.original_image_reference_limit -= 1;
    const auto other_limits = d::project_report(model, again.original(), limits);
    need(!other_limits.original_reused && other_limits.original_read == first.original_read,
         "Other capture limits used the cache");
    ProjectEditor edited(load_project_snapshot(fixture / "project"));
    need(edited.apply("Linked defaults",
                      [](Project& project) {
                          project.diff_configuration = with_diff_linked_paths(
                              project.diff_configuration, {"../bin/game.exe", {}, "link/inputs.json"});
                      }),
         "Defaults edit was not applied");
    const auto revised = ProjectReadView::retain(edited.retain_revision());
    const auto after_edit = d::project_report(revised, again.original(), cached);
    need(!after_edit.original_reused && after_edit.original_read == first.original_read,
         "Another mapping revision used the cache");
    // The check stops a report whose cached capture differs from a new read.
    (void)d::project_report(model, again.original(), cached);
    auto& data = d::LinkedOriginalCacheAccess::data(*cached.original_cache);
    need(!data.captures.empty(), "The cache has no captures");
    data.captures.begin()->second.input.annotations.push_back("Changed after the read");
    bool stopped = false;
    try {
        (void)d::project_report(model, again.original(), cached);
    } catch (const std::logic_error&) {
        stopped = true;
    }
    need(stopped, "The cache check did not see a changed capture");
}
void cases(const fs::path& root)
{
    const auto fixture = root / "fixture";
    testing::emit_link_symbol_fixture(fixture);
    const auto model = load_project_read_view(fixture / "project");
    const auto original = load_pe(fixture / "original.exe");
    const auto manifest = fixture / "inputs.json";
    write(
        manifest,
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})");
    d::LinkedWorkbenchPaths paths{fixture / "linked.exe", fixture / "linked.map", manifest};
    const auto source = d::capture_linked_workbench(original, paths);
    need(source.original().sha256() == original.sha256() && source.map() && source.objects() && source.project_source(),
         "Capture lost original/MAP/object ownership");
    need(source.objects()->objects.size() == 1 && source.project_source()->input("unit") == 0 &&
             source.manifest_sha256() == sha256(read_binary(manifest)),
         "Manifest identity or explicit binding lost");
    need(source.retained_bytes() > source.comparison_overhead() && source.comparison_overhead() > 0,
         "Capture accounting is invalid");
    d::ProjectReportOptions report_options;
    report_options.linked_source = *source.project_source();
    const auto first = d::project_report(model, source.original(), report_options);
    need(first.totals.matched_symbols == 4 && model.work_stats().legacy_materializations == 0,
         "Capture required a materialized mapping");
    const auto raw = d::capture_linked_workbench(original, paths, {}, nullptr, false);
    need(raw.objects() && !raw.project_source() && raw.objects()->objects.size() == source.objects()->objects.size(),
         "Raw evidence implied mapped unit authority");
    auto copy = source;
    auto moved = std::move(copy);
    need(copy.image().sha256() == moved.image().sha256(), "Move invalidated capture");
    auto mutable_original = original;
    auto mutable_paths = paths;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "linked-workbench-original-sealed") {
            mutable_original = testing::LinkObjectsFixture::image_bytes();
            mutable_paths = {};
        }
    };
    const auto sealed = d::capture_linked_workbench(mutable_original, mutable_paths, {}, &control);
    need(sealed.original().sha256() == original.sha256() && sealed.paths() == paths,
         "Callback changed sealed arguments");
    std::stop_source stop;
    stop.request_stop();
    control = {stop.get_token()};
    bool cancelled = false;
    try {
        (void)d::capture_linked_workbench(original, paths, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Capture ignored cancellation");
    d::LinkedWorkbenchLimits limits;
    limits.retained_bytes = 1;
    refuses([&] { (void)d::capture_linked_workbench(original, paths, limits); });
    limits = {};
    limits.image.sections = 0;
    refuses([&] { (void)d::capture_linked_workbench(original, paths, limits); });
    refuses([&] { (void)d::capture_linked_workbench(original, {paths.image, {}, paths.inputs}); });
    auto nul = paths;
    nul.image = fs::path(std::string("bad\0tail", 8));
    refuses([&] { (void)d::capture_linked_workbench(original, nul); });
    ProjectEditor configured(load_project_snapshot(fixture / "project"));
    need(configured.apply("Linked defaults",
                          [](Project& project) {
                              project.diff_configuration = with_diff_linked_paths(
                                  project.diff_configuration, {"../bin/game.exe", {}, "link/inputs.json"});
                              project.diff_configuration =
                                  with_diff_build_paths(project.diff_configuration, {{}, "../build", {}, {}, {}});
                          }),
         "Defaults edit was not applied");
    const auto defaults = d::configured_linked_paths(ProjectReadView::retain(configured.retain_revision()));
    need(defaults.image.lexically_normal() == (fixture / "bin/game.exe").lexically_normal() && defaults.map.empty() &&
             defaults.inputs.lexically_normal() == (fixture / "build/link/inputs.json").lexically_normal() &&
             defaults.image != defaults.image.lexically_normal(),
         "Defaults used CWD or required output IO");
    const auto entry = d::find_definition(source.objects()->objects[0].input.object, "Entry");
    need(entry.has_value(), "Fixture entry missing");
    const auto other_image = parse_pe(testing::SyntheticPe{}.build());
    write(fixture / "other.exe",
          std::string_view(reinterpret_cast<const char*>(other_image.bytes().data()), other_image.bytes().size()));
    const auto other = d::capture_linked_workbench(original, {fixture / "other.exe", {}, {}}, {}, nullptr, false);
    auto replaced = raw;
    control = {};
    control.progress = [&](const NativeTaskProgress&) { replaced = other; };
    const auto symbol = replaced.read_symbol(0, *entry, nullptr, &control);
    need(symbol.image_sha256 == source.image().sha256() && symbol.verified_fields == 3 &&
             replaced.image().sha256() == other.image().sha256(),
         "Callback retired linked symbol backing");
    refuses([&] { (void)other.read_symbol(0, 0); });
    std::stop_source symbol_stop;
    control = {symbol_stop.get_token()};
    control.progress = [&](const NativeTaskProgress&) { symbol_stop.request_stop(); };
    bool symbol_cancelled = false;
    try {
        (void)raw.read_symbol(0, *entry, nullptr, &control);
    } catch (const TaskCancelled&) {
        symbol_cancelled = true;
    }
    need(symbol_cancelled, "Retained symbol read ignored mid-operation cancellation");
    const auto compare_selected = [&](std::optional<DiffPreferences> prefs = {},
                                      const NativeTaskControl* task = nullptr) {
        return d::compare_selected_linked_symbol(model, source.original(), source.image(), *source.objects(), "actual",
                                                 "entry", "unit", {}, model.diff_configuration(), {}, 256, {}, &source,
                                                 task, prefs, true);
    };
    const auto baseline = compare_selected();
    need(baseline.ready && d::strict_score(baseline.result) == 100,
         "Retained selected comparison diverged from the CLI");
    auto prefs = model.diff_configuration().preferences();
    prefs.name = false;
    prefs.data_value = true;
    need(!compare_selected(prefs).ready, "Unsupported value-only evidence was silently treated as matching");
    auto overridden = report_options;
    overridden.preferences = prefs;
    const auto policy = d::project_report(model, source.original(), overridden);
    need(policy.totals.matched_symbols < first.totals.matched_symbols && model.diff_configuration().preferences().name,
         "View criteria were ignored or edited saved defaults");
    std::stop_source compare_stop;
    control = {compare_stop.get_token()};
    control.progress = [&](const NativeTaskProgress&) { compare_stop.request_stop(); };
    bool compare_cancelled = false;
    try {
        (void)compare_selected({}, &control);
    } catch (const TaskCancelled&) {
        compare_cancelled = true;
    }
    need(compare_cancelled, "Selected comparison ignored cancellation");
    refuses([&] {
        (void)d::compare_selected_linked_symbol(model, source.original(), source.image(), *source.objects(), "actual",
                                                "Entry", "unit", {}, model.diff_configuration(), {}, 256, {}, &source,
                                                nullptr, {}, true);
    });
    const auto hash = source.image().sha256();
    fs::remove(paths.image);
    fs::remove(paths.map);
    fs::remove(paths.inputs);
    fs::remove(fixture / "unit.obj");
    const auto cached = d::project_report(model, source.original(), report_options);
    need(cached.json == first.json && source.image().sha256() == hash, "A comparison reopened build outputs");
    need(raw.read_symbol(0, *entry).verified_fields == 3, "Selected linked bytes reopened removed outputs");
    refuses([&] { (void)d::capture_linked_workbench(original, paths); });
}
void optional_cases(const fs::path& root)
{
    testing::emit_link_symbol_fixture(root);
    const auto original = load_pe(root / "original.exe");
    const auto original_bytes = read_binary(root / "original.exe");
    const auto map_text = read_binary(root / "linked.map");
    const std::string manifest =
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
    write(root / "inputs.json", manifest);
    const d::LinkedWorkbenchPaths paths{root / "linked.exe", root / "linked.map", root / "inputs.json"};
    const auto baseline = d::capture_linked_workbench(original, paths);
    const auto raw_json = d::linked_report_json(d::compare_linked_images(baseline.original(), baseline.image())).dump();
    const auto capture = [&](const d::LinkedWorkbenchPaths& selected, const NativeTaskControl* control = nullptr,
                             d::LinkedWorkbenchLimits limits = {}) {
        return d::capture_linked_workbench(original, selected, limits, control, true,
                                           d::LinkedOptionalPolicy::PreserveRaw);
    };
    const auto verify = [&](const d::LinkedWorkbenchSource& source) {
        need(source.original().sha256() == baseline.original().sha256() &&
                 source.image().sha256() == baseline.image().sha256(),
             "Refusal changed mandatory image identity");
        need(d::linked_report_json(d::compare_linked_images(source.original(), source.image())).dump() == raw_json,
             "Optional refusal changed raw/header verdicts");
        need(source.retained_bytes() >= source.original().bytes().size() + source.image().bytes().size(),
             "Partial source lost its retention accounting");
    };
    const auto valid = capture(paths);
    need(valid.map_capture().state == d::LinkedArtifactState::Captured &&
             valid.inputs_capture().state == d::LinkedArtifactState::Captured && valid.project_source() &&
             valid.objects(),
         "Valid optional evidence was not captured");
    verify(valid);
    auto selected = paths;
    selected.map = root / "missing.map";
    const auto absent = capture(selected);
    need(absent.map_capture().state == d::LinkedArtifactState::Refused && !absent.map_capture().problem.empty() &&
             absent.inputs_capture().state == d::LinkedArtifactState::Blocked && !absent.map() && !absent.objects() &&
             !absent.project_source() && absent.manifest_sha256().empty(),
         "Missing MAP granted input or unit authority");
    verify(absent);
    refuses([&] { (void)d::capture_linked_workbench(original, selected); });
    selected.map = root / "bad.map";
    write(selected.map, std::string("bad\0map", 7));
    auto mutable_paths = selected;
    NativeTaskControl control;
    control.progress = [&](const auto& p) {
        if (p.phase == "linked-workbench-original-sealed")
            mutable_paths = paths;
    };
    const auto malformed = capture(mutable_paths, &control);
    need(malformed.paths().map == selected.map && malformed.map_capture().state == d::LinkedArtifactState::Refused &&
             malformed.inputs_capture().state == d::LinkedArtifactState::Blocked,
         "Optional capture borrowed caller paths or accepted malformed MAP");
    verify(malformed);
    selected.map.clear();
    const auto blocked = capture(selected);
    need(blocked.map_capture().state == d::LinkedArtifactState::NotSelected &&
             blocked.inputs_capture().state == d::LinkedArtifactState::Blocked,
         "Unselected MAP was confused with a captured manifest");
    verify(blocked);
    selected = paths;
    selected.inputs = root / "bad.json";
    write(selected.inputs, "{");
    const auto bad_manifest = capture(selected);
    need(bad_manifest.map() && bad_manifest.map_capture().state == d::LinkedArtifactState::Captured &&
             bad_manifest.inputs_capture().state == d::LinkedArtifactState::Refused && !bad_manifest.objects() &&
             !bad_manifest.project_source(),
         "Malformed manifest retired the MAP or invented object evidence");
    verify(bad_manifest);
    selected.inputs = root / "missing.json";
    const auto missing_manifest = capture(selected);
    need(missing_manifest.map() && missing_manifest.inputs_capture().state == d::LinkedArtifactState::Refused,
         "Missing manifest hid captured MAP");
    verify(missing_manifest);
    selected.inputs = root / "broken.json";
    write(
        selected.inputs,
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"broken","unit":"unit","map_object":"unit.obj","path":"broken.obj"}]})");
    write(root / "broken.obj", "broken");
    const auto broken = capture(selected);
    need(broken.map() && broken.inputs_capture().state == d::LinkedArtifactState::Refused && !broken.objects(),
         "Refused object became comparison evidence");
    verify(broken);
    selected.inputs = root / "duplicate.json";
    write(
        selected.inputs,
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"one","unit":"unit","map_object":"unit.obj","path":"unit.obj"},{"id":"two","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})");
    const auto duplicate = capture(selected);
    need(duplicate.map() && !duplicate.project_source() && !duplicate.objects() &&
             duplicate.inputs_capture().state == d::LinkedArtifactState::Refused &&
             duplicate.manifest_sha256().size() == 64,
         "Duplicate unit binding granted authority or lost known provenance");
    verify(duplicate);
    selected = paths;
    selected.map = root / "large.map";
    write(selected.map, std::string(4 * 1024 * 1024, 'x'));
    d::LinkedWorkbenchLimits limits;
    limits.retained_bytes = 16 * 1024 * 1024;
    const auto limited = capture(selected, nullptr, limits);
    need(limited.map_capture().state == d::LinkedArtifactState::Refused && limited.map_capture().limited &&
             limited.inputs_capture().state == d::LinkedArtifactState::Blocked &&
             limited.retained_bytes() <= limits.retained_bytes,
         "Optional limit was not represented within its bound");
    verify(limited);
    refuses([&] { (void)d::capture_linked_workbench(original, selected, limits); });
    selected = paths;
    selected.image = root / "missing.exe";
    refuses([&] { (void)capture(selected); });
    selected = paths;
    selected.map = fs::path(std::string("bad\0tail", 8));
    refuses([&] { (void)capture(selected); });
    refuses([&] {
        (void)d::capture_linked_workbench(original, paths, {}, nullptr, true, static_cast<d::LinkedOptionalPolicy>(99));
    });
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "linked-workbench-map-resolved")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)capture({paths.image, root / "missing.map", paths.inputs}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancellation was downgraded to optional refusal");
    bool image_ready = false, callback_ran = false, callback_threw = false;
    control = {};
    control.progress = [&](const auto& p) {
        if (p.phase == "linked-workbench-image-captured")
            image_ready = true;
        else if (image_ready && !p.phase.starts_with("linked-workbench-")) {
            callback_ran = true;
            throw ValidationError("callback-sentinel");
        }
    };
    try {
        (void)capture(paths, &control);
    } catch (const ValidationError& e) {
        callback_threw = std::string_view(e.what()) == "callback-sentinel";
    }
    need(callback_ran && callback_threw, "Callback error was hidden as artifact refusal");
    // Refusal states and raw verdicts are owned: repairing/removing files is not a refresh.
    const auto problem = malformed.map_capture().problem;
    write(root / "bad.map", std::string_view(reinterpret_cast<const char*>(map_text.data()), map_text.size()));
    fs::remove(paths.map);
    fs::remove(paths.inputs);
    fs::remove(root / "unit.obj");
    need(malformed.map_capture().problem == problem && malformed.map_capture().state == d::LinkedArtifactState::Refused,
         "Refusal consulted repaired outputs");
    verify(malformed);
    need(read_binary(root / "original.exe") == original_bytes, "Optional capture changed the original image");
}
void import_cases(const fs::path& root)
{
    need(fs::create_directory(root), "Import case directory exists");
    const auto bytes = testing::pe_imports_fixture();
    const auto original = parse_pe(bytes);
    auto rebuilt_bytes = bytes;
    testing::put32(rebuilt_bytes, testing::SyntheticPe::kernel_descriptor, 0);
    testing::put32(rebuilt_bytes, testing::SyntheticPe::kernel_descriptor + 4, 1);
    const auto rebuilt = root / "linked.exe";
    write(rebuilt, std::string_view(reinterpret_cast<const char*>(rebuilt_bytes.data()), rebuilt_bytes.size()));
    const d::LinkedWorkbenchPaths paths{rebuilt, {}, {}};
    const auto captured = d::capture_linked_workbench(original, paths);
    const auto& imports = captured.imports();
    need(imports.target.layout && imports.base.layout && imports.order &&
             imports.target.layout->normal().import_count == 3ull &&
             imports.base.layout->delay().import_count == 2ull && imports.order->normal.dll_order_equal == true &&
             !imports.order->normal.lookup_import_order_equal && imports.order->normal.iat_slot_rvas_equal == true,
         "Import capture lost independent raw/name/order evidence");
    const auto raw = d::compare_linked_images(captured.original(), captured.image());
    const auto shown = d::linked_report_json(raw, nullptr, nullptr, &imports);
    need(shown.at("capabilities").at("import_order") == true &&
             shown.at("imports").at("target").at("normal").at("import_count") == 3 &&
             shown.at("imports").at("base").at("normal").at("identities_complete") == false &&
             shown.at("results") == d::linked_report_json(raw).at("results"),
         "Import presentation changed scores/raw verdicts or invented identities");
    auto no_rows = raw;
    no_rows.row_limit = 0;
    const auto empty = d::linked_report_json(no_rows, nullptr, nullptr, &imports);
    need(empty.at("imports").at("order") == shown.at("imports").at("order") &&
             empty.at("imports").at("target").at("normal").at("descriptors").empty() &&
             empty.at("imports").at("target").at("normal").at("rows_complete") == false,
         "Import row limits changed complete comparison findings");
    d::LinkedWorkbenchLimits limits;
    limits.import_order.work = 1;
    const auto work_limited = d::capture_linked_workbench(original, paths, limits);
    need(work_limited.imports().target.layout && work_limited.imports().base.layout && !work_limited.imports().order &&
             work_limited.imports().order_limited,
         "Order work refusal discarded captured metadata or killed raw input capture");
    limits = {};
    limits.imports.input_bytes = 1;
    const auto input_limited = d::capture_linked_workbench(original, paths, limits);
    need(!input_limited.imports().target.layout && !input_limited.imports().base.layout &&
             input_limited.imports().target.limited && input_limited.imports().base.limited,
         "Import input refusal became a raw-comparison failure");
    auto larger_bytes = rebuilt_bytes;
    larger_bytes.push_back(std::byte{1});
    const auto larger_path = root / "larger.exe";
    write(larger_path, std::string_view(reinterpret_cast<const char*>(larger_bytes.data()), larger_bytes.size()));
    limits = {};
    limits.imports.input_bytes = original.bytes().size();
    const auto partial = d::capture_linked_workbench(original, {larger_path, {}, {}}, limits);
    need(partial.imports().target.layout && !partial.imports().base.layout && partial.imports().base.limited &&
             !partial.imports().order && partial.retained_bytes() <= limits.retained_bytes,
         "One import side could not remain inspectable after the other exceeded its budget");
    limits = {};
    limits.import_order.work = 0;
    refuses([&] { (void)d::capture_linked_workbench(original, paths, limits); });
    NativeTaskControl control;
    control.progress = [](const auto& p) {
        if (p.phase == "pe-import-identities")
            throw ValidationError("import-observer-sentinel");
    };
    bool propagated = false;
    try {
        (void)d::capture_linked_workbench(original, paths, {}, &control, true, d::LinkedOptionalPolicy::PreserveRaw);
    } catch (const ValidationError& error) {
        propagated = std::string_view(error.what()) == "import-observer-sentinel";
    }
    need(propagated, "Import observer failure was hidden as an optional refusal");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-import-image-owned")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::capture_linked_workbench(original, paths, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Import capture ignored cancellation");
    const auto foreign = testing::LinkObjectsFixture::image_bytes();
    const auto foreign_report = d::compare_linked_images(foreign, captured.image());
    refuses([&] { (void)d::linked_report_json(foreign_report, nullptr, nullptr, &imports); });
    fs::remove(rebuilt);
    need(d::linked_report_json(raw, nullptr, nullptr, &imports) == shown, "Import rendering reread a deleted output");
    need(d::escaped_import_bytes(std::string("A\\", 2) + "\xe9") == "A\\\\\\xe9",
         "Import bytes were decoded, lost or ambiguously escaped");
    need(d::linked_report_text(raw, nullptr, nullptr, {}, &imports).find("Import inspection:") != std::string::npos,
         "Text import evidence was not exposed");
}
void resource_cases(const fs::path& root)
{
    need(fs::create_directory(root), "Resource case directory exists");
    auto bytes = testing::pe_resources_fixture();
    auto rebuilt_bytes = bytes;
    rebuilt_bytes[testing::synthetic_at(0x2380)] = std::byte{0x12};
    const auto path = root / "linked.exe";
    const auto save = [&](const auto& data) {
        write(path, std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
    };
    save(rebuilt_bytes);
    const auto original = parse_pe(bytes);
    const d::LinkedWorkbenchPaths paths{path, {}, {}};
    const auto captured = d::capture_linked_workbench(original, paths);
    const auto& resources = captured.resources();
    need(resources.target.layout && resources.base.layout && resources.comparison &&
             resources.comparison->resource_set_equal == true && resources.comparison->payload_content_equal == false &&
             resources.comparison->equal_payloads == 2 && resources.comparison->different_payloads == 1,
         "Resources lost independent content and identity findings");
    need(resources.comparison->retained_bytes > 4096 && captured.retained_bytes() < 1024ull * 1024 * 1024,
         "Resource comparison was not charged to source retention");
    const auto prefix = captured.read_resource_preview(DiffMaskSide::Target, 0, 3);
    need(prefix.truncated && prefix.rva == 0x2380 && prefix.declared_size == 4 && prefix.bytes.size() == 3 &&
             prefix.bytes[0] == std::byte{0x11} && prefix.image_sha256 == original.sha256(),
         "Original prefix lost geometry, backing or identity");
    const auto other = captured.read_resource_preview(DiffMaskSide::Base, 0);
    need(!other.truncated && other.bytes.size() == 4 && other.bytes[0] == std::byte{0x12},
         "Base preview used original bytes");
    auto replaceable = captured;
    const auto retained_hash = captured.original().sha256();
    NativeTaskControl replace;
    replace.progress = [&](const auto& p) {
        if (p.phase == "linked-resource-preview-ready")
            replaceable = d::capture_linked_workbench(parse_pe(rebuilt_bytes), paths);
    };
    need(replaceable.read_resource_preview(DiffMaskSide::Target, 0, 3, &replace).image_sha256 == retained_hash,
         "Preview observer replacement invalidated the retained source");
    need(replaceable.original().sha256() != retained_hash, "Preview replacement fixture did not change source");
    std::stop_source preview_stop;
    NativeTaskControl preview_control{preview_stop.get_token()};
    preview_control.progress = [&](const auto&) {
        preview_control = {};
        preview_stop.request_stop();
    };
    bool preview_cancelled = false;
    try {
        (void)captured.read_resource_preview(DiffMaskSide::Target, 0, 3, &preview_control);
    } catch (const TaskCancelled&) {
        preview_cancelled = true;
    }
    need(preview_cancelled, "Replacing the public preview observer discarded captured cancellation");
    refuses([&] { (void)captured.read_resource_preview(DiffMaskSide::Both, 0); });
    refuses([&] { (void)captured.read_resource_preview(DiffMaskSide::Target, 99); });
    refuses([&] { (void)captured.read_resource_preview(DiffMaskSide::Target, 0, 65537); });
    const auto raw = d::compare_linked_images(captured.original(), captured.image());
    const auto report = d::linked_report_json(raw, nullptr, nullptr, nullptr, &resources);
    need(report.at("capabilities").at("structured_resources") == true &&
             report.at("resources").at("comparison").at("different_payloads") == 1 &&
             report.at("results") == d::linked_report_json(raw).at("results"),
         "Resource report altered raw scores or hid payload differences");
    need(report.at("resources")
                 .at("target")
                 .at("directories")[4]
                 .at("entries")[0]
                 .at("name")
                 .at("utf16le_hex")
                 .get<std::string>() == "410000005a00",
         "Embedded NUL UTF-16 name was truncated or decoded");
    auto no_rows = raw;
    no_rows.row_limit = 0;
    const auto bounded = d::linked_report_json(no_rows, nullptr, nullptr, nullptr, &resources).at("resources");
    need(bounded.at("comparison").at("rows").empty() && bounded.at("comparison").at("different_payloads") == 1 &&
             bounded.at("target").at("statistics").at("data_entry_payload_bytes") == 14 &&
             bounded.at("target").at("presentation").at("rows_complete") == false,
         "Resource row prefix changed complete statistics");
    need(d::linked_report_text(raw, nullptr, nullptr, {}, nullptr, &resources).find("Resource inspection:") !=
             std::string::npos,
         "Text report omitted resource inspection");
    const auto foreign = d::compare_linked_images(testing::LinkObjectsFixture::image_bytes(), captured.image());
    refuses([&] { (void)d::linked_report_json(foreign, nullptr, nullptr, nullptr, &resources); });
    fs::remove(path);
    need(captured.read_resource_preview(DiffMaskSide::Base, 0).bytes == other.bytes &&
             d::linked_report_json(raw, nullptr, nullptr, nullptr, &resources) == report,
         "Resource previews or reports reread deleted artifacts");
    save(rebuilt_bytes);
    d::LinkedWorkbenchLimits limits;
    limits.resources.input_bytes = 1;
    const auto refused = d::capture_linked_workbench(original, paths, limits);
    need(!refused.resources().target.layout && refused.resources().target.limited && refused.imports().target.layout &&
             !refused.resources().comparison,
         "Optional resource refusal discarded imports or required images");
    limits = {};
    limits.resource_comparison.work = 1;
    const auto limited = d::capture_linked_workbench(original, paths, limits);
    need(limited.resources().target.layout && limited.resources().comparison &&
             limited.resources().comparison->limited && limited.resources().comparison->rows.empty(),
         "Resource comparison work limit published partial logical findings");
    limits = {};
    limits.resources.payload_bytes = 1;
    const auto unhashed = d::capture_linked_workbench(original, paths, limits);
    need(unhashed.read_resource_preview(DiffMaskSide::Target, 0).bytes[0] == std::byte{0x11},
         "A hash-work limit hid retained prefix bytes");
    // Two initialized bytes followed by an unmapped gap are not four zeros.
    testing::put32(bytes, testing::synthetic_at(0x22c0), 0x23fe);
    save(bytes);
    const auto partial = d::capture_linked_workbench(parse_pe(bytes), paths);
    const auto unknown = partial.read_resource_preview(DiffMaskSide::Target, 0);
    need(unknown.bytes.size() == 4 && unknown.bytes[0] && unknown.bytes[1] && !unknown.bytes[2] && !unknown.bytes[3],
         "Resource preview fabricated missing backing");
    testing::put32(bytes, testing::synthetic_at(0x22c0), 0x4000);
    save(bytes);
    const auto invalid = d::capture_linked_workbench(parse_pe(bytes), paths);
    refuses([&] { (void)invalid.read_resource_preview(DiffMaskSide::Target, 0); });
    NativeTaskControl control;
    control.progress = [](const auto& p) {
        if (p.phase == "pe-resource-image-owned")
            throw ValidationError("resource-observer-sentinel");
    };
    bool propagated = false;
    try {
        (void)d::capture_linked_workbench(original, paths, {}, &control, true, d::LinkedOptionalPolicy::PreserveRaw);
    } catch (const ValidationError& error) {
        propagated = std::string_view(error.what()) == "resource-observer-sentinel";
    }
    need(propagated, "Resource callback failure became an optional refusal");
    std::stop_source stop;
    control = {stop.get_token()};
    control.progress = [&](const auto& p) {
        if (p.phase == "pe-resource-directories")
            stop.request_stop();
    };
    bool cancelled = false;
    try {
        (void)d::capture_linked_workbench(original, paths, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Resource capture ignored cancellation");
}
void variant_cases(const fs::path& root)
{
    const auto fixture = root / "fixture";
    testing::emit_link_symbol_fixture(fixture);
    const auto original = load_pe(fixture / "original.exe");
    const auto real = read_binary(fixture / "linked.exe");
    const auto lfanew = static_cast<std::size_t>(std::to_integer<unsigned>(real[60])) |
                        static_cast<std::size_t>(std::to_integer<unsigned>(real[61])) << 8;
    need(std::all_of(real.begin() + lfanew + 8, real.begin() + lfanew + 12, [](auto b) { return b == std::byte{}; }),
         "Variant fixture expects a zero link timestamp");
    // A variant link differs from the real one in its timestamp; its MAP says so.
    auto variant = real;
    for (std::size_t n = 0; n < 4; ++n)
        variant[lfanew + 8 + n] = std::byte{static_cast<unsigned char>(0x78 - 0x22 * n)};
    const auto save = [](const fs::path& path, const std::vector<std::byte>& bytes) {
        write(path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    };
    save(fixture / "variant.exe", variant);
    auto map = std::string(reinterpret_cast<const char*>(read_binary(fixture / "linked.map").data()),
                           read_binary(fixture / "linked.map").size());
    const auto at = map.find("Timestamp is 00000000");
    need(at != map.npos, "Variant fixture MAP has no zero timestamp");
    map.replace(at, 21, "Timestamp is 12345678");
    write(fixture / "variant.map", map);
    const auto manifest = fixture / "inputs.json";
    write(
        manifest,
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})");
    DiffMaskRules timestamp;
    timestamp.enabled[static_cast<std::size_t>(DiffMaskRule::CoffTimestamp)] = true;
    d::LinkedWorkbenchPaths paths{fixture / "linked.exe", fixture / "variant.map", manifest};
    // The variant MAP alone does not describe the real executable.
    refuses([&] { (void)d::capture_linked_workbench(original, paths); });
    paths.variant = fixture / "variant.exe";
    refuses([&] { (void)d::capture_linked_workbench(original, paths); });
    paths.variant_rules = timestamp;
    const auto source = d::capture_linked_workbench(original, paths);
    need(source.map() && source.map()->variant && source.objects() && source.project_source(),
         "Proven variant MAP was not captured");
    const auto& proof = *source.map()->variant;
    need(proof.timestamp() == 0x12345678 && proof.excluded_bytes() == 4 &&
             proof.real_image_sha256() == source.image().sha256() && proof.image_sha256() == sha256(variant),
         "Variant proof recorded the wrong identity");
    const auto direct = d::capture_linked_workbench(original, {fixture / "linked.exe", fixture / "linked.map", manifest});
    need(direct.objects()->matched_fields == source.objects()->matched_fields &&
             direct.objects()->consistent_sections == source.objects()->consistent_sections,
         "Variant MAP placed the real image differently");
    const auto json = d::link_map_json(*source.map(), 0);
    need(json.at("variant").at("timestamp") == 0x12345678 && json.at("variant").at("rules")[0] == "coff_timestamp" &&
             d::link_map_json(*direct.map(), 0).at("variant").is_null(),
         "Variant evidence missing from the MAP report");
    // A proof binds only its own real image.
    refuses([&] {
        (void)d::bind_link_map(source.map()->map, original, {}, nullptr, &proof);
    });
    // Bytes outside the rule masks must match.
    auto changed = variant;
    const auto& section = source.image().sections().front();
    changed[section.raw_offset] ^= std::byte{1};
    save(fixture / "variant.exe", changed);
    refuses([&] { (void)d::capture_linked_workbench(original, paths); });
    const auto preserved = d::capture_linked_workbench(original, paths, {}, nullptr, true,
                                                       d::LinkedOptionalPolicy::PreserveRaw);
    need(!preserved.map() && preserved.map_capture().state == d::LinkedArtifactState::Refused &&
             preserved.map_capture().problem.find("outside the PE rule masks") != std::string::npos &&
             preserved.inputs_capture().state == d::LinkedArtifactState::Blocked,
         "A refused variant proof did not block the MAP");
    paths.map.clear();
    refuses([&] { (void)d::capture_linked_workbench(original, paths); });
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); cases(root); }},
        {"the_original_cache_gives_the_full_report", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); the_original_cache_gives_the_full_report(root); }},
        {"the_selected_score_leaves_padding_out", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); the_selected_score_leaves_padding_out(root); }},
        {"optional_cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); optional_cases(root / "optional"); }},
        {"import_cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); import_cases(root / "imports"); }},
        {"resource_cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); resource_cases(root / "resources"); }},
        {"variant_cases", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); fs::create_directory(root / "variant"); variant_cases(root / "variant"); }},
    });
}
