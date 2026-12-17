#include "../src/diff_report_capture.hpp"
#include "../src/diff_codeview.hpp"
#include "../src/diff_rebuilt_input.hpp"
#include "../src/diff_report_project.hpp"
#include "../src/diff_report_weak.hpp"
#include "../src/diff_unit_type_snapshot.hpp"
#include "../src/diff_unit_types.hpp"
#include "../src/omf_records.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "../src/diff_link_symbol_cli.hpp"
#include "diff_record_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/diff_link_map.hpp"
#include "diffzilla/resource_file.hpp"
#include "json.hpp"
#include <chrono>
#include <cmath>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
using Json = nlohmann::json;
namespace fs = std::filesystem;
using ::diffzilla::test::require;
void write(const fs::path& p, const auto& bytes)
{
    std::ofstream output(p, std::ios::binary);
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    output.close();
}
void unit_scoped_conflicts()
{
    using namespace d::report_detail;
    Capture capture(sha256("report-unit-scope"), 0, nullptr, nullptr);
    ComparisonUnit a{"a", "module", "A", "a.obj", {}, {}, {}}, b{"b", "module", "B", "b.obj", {}, {}, {}};
    const auto add = [&](const ComparisonUnit& unit, std::string id, bool derived) {
        auto entry = capture.initial(unit, id, "symbol", "symbol", "section", "symbol", d::ReportKind::Data);
        entry.sample.state = d::ReportState::Exact;
        entry.sample.analysis_complete = entry.sample.extent_confirmed = entry.sample.placement_matches = true;
        entry.sample.strict_percent = entry.sample.code_only_percent = 100;
        if (derived) {
            entry.sample.count_symbol = false;
            entry.value["definition_id"] = "definition:shared";
        }
        return capture.append(std::move(entry));
    };
    const auto first = add(a, "definition:shared", false);
    add(a, "range:shared", true);
    add(b, "definition:shared", false);
    add(b, "range:shared", true);
    capture.invalidate_pairing(first);
    capture.invalidate_pairing(first);
    const auto summary = capture.summarize();
    for (const auto& entry : summary.records) {
        if (entry["unit_id"] == "a")
            require(entry["state"] == "incomplete" && entry["diagnostics"].size() == 1,
                    "Pairing conflict missed a derived range or duplicated its cause");
        else
            require(entry["state"] == "exact" && entry["analysis_complete"] == true,
                    "Pairing conflict escaped its unit scope");
    }
}
// Every message that carries the shared-input marker, by source file. hit runs the real producer so that it
// refuses with that message; an empty hit gives the reason it is not run here. not_cached gives the reason a
// refusal cannot reach the unit cache: such a hit only shows that the producer refuses with the marked message.
// The source scan fails when a marked message is added, removed or reworded without a change to this table, so
// no producer can lose its marker unnoticed. A limit that is fixed, or that depends only on the one read that
// meets it, carries no marker and is not listed: the 96 MiB paired data record limit in diff_records.cpp, for
// example, depends only on the unit's own inputs, which are in the cache key, so a unit it refuses may be cached.
struct SharedLimitProducer {
    std::string_view file, message;
    std::size_t uses = 1;
    std::function<void()> hit;
    std::string_view not_run = {};
    std::string_view not_cached = {};
};
std::map<std::pair<std::string, std::string>, std::size_t> marked_messages_in_source()
{
#ifndef DIFFZILLA_SOURCE_ROOT
#error "diff_report_project tests need DIFFZILLA_SOURCE_ROOT"
#endif
    constexpr std::string_view macro = "DIFFZILLA_SHARED_INPUT_LIMIT";
    const fs::path root = DIFFZILLA_SOURCE_ROOT;
    std::map<std::pair<std::string, std::string>, std::size_t> found;
    for (const auto& item : fs::recursive_directory_iterator(root / "src")) {
        const auto extension = item.path().extension();
        if (!item.is_regular_file() || (extension != ".cpp" && extension != ".hpp"))
            continue;
        std::ifstream input(item.path(), std::ios::binary);
        const std::string text{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
        const auto file = fs::relative(item.path(), root).generic_string();
        for (auto at = text.find(macro); at != std::string::npos; at = text.find(macro, at + macro.size())) {
            auto close = at;
            while (close && (text[close - 1] == ' ' || text[close - 1] == '\n' || text[close - 1] == '\r'))
                --close;
            if (!close || text[close - 1] != '"')
                continue; // The definition and the reader's constant, not a producer.
            --close;
            auto open = close;
            do {
                require(open > 0, "Unterminated literal before the marker in " + file);
                open = text.rfind('"', open - 1);
                require(open != std::string::npos, "Unterminated literal before the marker in " + file);
            } while (open && text[open - 1] == '\\');
            ++found[{file, text.substr(open + 1, close - open - 1)}];
        }
    }
    return found;
}
void shared_input_limits_do_not_cache_units(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    fs::create_directories(directory / "pdb");
    testing::PdbDiffFixture pdb_fixture(directory / "pdb");
    const auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    d::ProjectReportOptions options;
    options.rebuilt_object = fixture.object_path;
    options.unit = "unit";
    options.unit_cache_tool = "shared-input-limit-test";
    options.content_digest = model.digest();
    const auto object = d::load_coff(fixture.object_path);
    const auto typed_object = d::load_coff(pdb_fixture.comdat_path);
    const auto selections = d::capture_unit_type_servers({{"unit", pdb_fixture.pdb_path}});
    // What a snapshot charges for the one selection before it reads the PDB.
    const auto selection_charge = 4096 + 4 * std::string_view("unit").size() +
                                  4 * selections.files().begin()->second.native().size() * sizeof(fs::path::value_type);
    constexpr std::string_view archive_header = "!<arch>\n";
    const auto empty_archive = [&] {
        return d::parse_archive(std::as_bytes(std::span(archive_header.data(), archive_header.size())));
    };
    const auto weak_merge = [](std::size_t admitted, std::size_t target, std::size_t retained) {
        d::report_detail::WeakRegistry registry{d::WeakContractPolicy{}};
        registry.merge(Json{{"admitted", admitted}, {"target", target}, {"retained", retained}});
    };
    constexpr std::size_t weak_records = 32768;
    constexpr auto not_report = "Not read for an object report unit";
    constexpr auto snapshot_uncached =
        "Only a report with a captured PDB snapshot (type_snapshot) reads it, and such a report has no unit cache";
    // The rebuilt input's own bookkeeping before the path and selector are charged.
    constexpr std::size_t rebuilt_overhead = sizeof(d::RebuiltInput) + sizeof(d::RebuiltInputLimits) + 1024;
    const auto rebuilt_path_bytes = fixture.object_path.native().size() * 2 * sizeof(fs::path::value_type);
    const std::vector<SharedLimitProducer> producers{
        {"src/diff_coff.cpp", "memory limit exceeded", 1, [&] {
             d::Limits limits;
             limits.retained_bytes = 1;
             (void)d::parse_coff(object.raw_bytes(), limits);
         }},
        {"src/diff_coff.cpp", "reading the input exceeded the memory limit", 1, [&] {
             d::Limits limits;
             limits.retained_bytes = 2;
             (void)d::load_coff(fixture.object_path, limits);
         }},
        {"src/diff_omf.cpp", "memory limit exceeded", 2, [] {
             const std::vector<std::byte> module{std::byte{0x80}, std::byte{2}, {}, {}, std::byte{0x7e}};
             d::Limits limits;
             limits.retained_bytes = 1;
             (void)d::parse_coff(module, limits);
         }},
        {"src/omf_records.cpp", "memory limit exceeded", 1, [] {
             // A module header, then one name, which the reader charges.
             const std::vector<std::byte> module{std::byte{0x80}, std::byte{2},    {},           {},
                                                 std::byte{0x7e}, std::byte{0x96}, std::byte{3}, {},
                                                 std::byte{1},    std::byte{0x41}, std::byte{0x25}};
             omf::Limits limits{1024, 1, 16, 16, 16};
             (void)omf::read_module(module, limits);
         }},
        {"src/diff_archive.cpp", "memory limit exceeded", 1, [&] {
             d::ArchiveLimits limits;
             limits.retained_bytes = 1;
             (void)d::parse_archive(std::as_bytes(std::span(archive_header.data(), archive_header.size())), limits);
         }},
        {"src/diff_archive.cpp", "reading the input exceeded the memory limit", 1, [&] {
             d::ArchiveLimits limits;
             limits.retained_bytes = 2;
             (void)d::load_archive(fixture.object_path, limits);
         }},
        {"src/diff_archive.cpp", "reading the input exceeded the memory limit", 1, [&] {
             d::ArchiveLimits limits;
             limits.retained_bytes = 2;
             const auto library = directory / "shared-limit.lib";
             std::ofstream(library, std::ios::binary) << archive_header;
             (void)d::load_object_or_archive(library, {}, limits);
         }},
        {"src/diff_archive.cpp", "reading the input exceeded the memory limit", 1, [&] {
             d::Limits limits;
             limits.retained_bytes = 2;
             (void)d::load_object_or_archive(fixture.object_path, limits);
         }},
        {"src/diff_codeview.cpp", "CodeView memory limit exceeded", 1, [] {
             const std::vector<std::byte> types{std::byte{2}, {}, {}, {}, std::byte{2}, {}, std::byte{1}, std::byte{16}};
             const auto coff = emit_coff(ExportPlan(
                 {{"types", ".debug$T", Rva{}, 1, SectionKind::Data, InitializedData{types}}}, {}, {}));
             const auto debug = d::read_object_debug_types(d::parse_coff(coff.bytes), nullptr, 1);
             require(debug.diagnostic.starts_with("CodeView memory limit exceeded"), "CodeView did not reach its memory limit");
             throw ValidationError(debug.diagnostic);
         }},
        {"src/diff_pdb.cpp", "memory limit exceeded", 1, [] {
             const std::vector<std::byte> bytes(2);
             d::PdbTypeLimits limits;
             limits.retained_bytes = 1;
             (void)d::parse_pdb_types(bytes, limits);
         }},
        {"src/diff_pdb.cpp", "enriched-object memory limit exceeded", 2, [&] {
             (void)d::with_type_server(typed_object, d::load_pdb_types(pdb_fixture.pdb_path), nullptr, 1);
         }},
        {"src/diff_pdb_file.cpp", "path memory limit exceeded", 1, [&] {
             d::PdbTypeLimits limits;
             limits.retained_bytes = 1;
             (void)d::load_pdb_types(pdb_fixture.pdb_path, limits);
         }},
        {"src/diff_pdb_file.cpp", "reading the input exceeded the memory limit", 1, [&] {
             d::PdbTypeLimits limits;
             limits.retained_bytes = pdb_fixture.pdb_path.native().size() * 8 + 1024 + 2;
             (void)d::load_pdb_types(pdb_fixture.pdb_path, limits);
         }},
        {"src/diff_unit_types.cpp", "aggregate retention limit exceeded", 1, [] {
             d::UnitTypeServerInputs inputs(d::capture_unit_type_servers({}), false);
             (void)inputs.available(d::retained_inputs_limit + 1);
         }},
        {"src/diff_unit_types.cpp", "No memory is available to read the PDB", 1, [&] {
             d::UnitTypeServerInputs inputs(selections);
             d::UnitTypeServerCapture capture;
             (void)inputs.apply(typed_object, "unit",
                                d::retained_inputs_limit - inputs.retained_bytes() - typed_object.retained_bytes() - 1, capture);
         }},
        {"src/diff_unit_types.cpp", "Reading the PDB exceeded the memory limit", 1, {},
         "Checked after the PDB reader, which refuses first with its own marked limit"},
        {"src/diff_unit_types.cpp", "object retention limit exceeded", 1, [&] {
             d::UnitTypeServerInputs inputs(selections);
             d::UnitTypeServerCapture capture;
             (void)inputs.apply(typed_object, "unit",
                                d::retained_inputs_limit - inputs.retained_bytes() - typed_object.retained_bytes() + 1, capture);
         }},
        {"src/diff_unit_type_snapshot.cpp", "The PDB selections exceed the memory limit", 1, [] {
             (void)d::capture_unit_type_snapshot(d::capture_unit_type_servers({}), 1);
         }, {}, snapshot_uncached},
        {"src/diff_unit_type_snapshot.cpp", "The PDB inputs exceed the memory limit", 1, [&] {
             (void)d::capture_unit_type_snapshot(selections, 65536 + selections.retained_bytes() + 64);
         }, {}, snapshot_uncached},
        {"src/diff_unit_type_snapshot.cpp", "There is no memory available to read the PDB", 1, [&] {
             (void)d::capture_unit_type_snapshot(selections, 65536 + selections.retained_bytes() + selection_charge);
         }, {}, snapshot_uncached},
        {"src/diff_unit_type_snapshot.cpp", "Applying PDB types would exceed the memory limit", 1, [&] {
             const auto snapshot = d::capture_unit_type_snapshot(d::capture_unit_type_servers({}), 1024 * 1024);
             d::UnitTypeServerCapture capture;
             (void)snapshot.apply(object, "unit", 512ull * 1024 * 1024 + 1, capture);
         }, {}, snapshot_uncached},
        {"src/diff_rebuilt_input.hpp", "Rebuilt input leaves no PDB input budget", 1, [&] {
             (void)d::capture_rebuilt_type_server(d::RebuiltInput{object, {}, {}}, pdb_fixture.pdb_path, nullptr, 1);
         }},
        {"src/diff_rebuilt_input.hpp", "Rebuilt archive leaves no member input budget", 1, [&] {
             d::RebuiltInputLimits limits;
             limits.retained_bytes = 1;
             (void)d::capture_rebuilt_member(empty_archive(), 0, nullptr, limits);
         }},
        {"src/diff_rebuilt_input.hpp", "Rebuilt input memory budget exceeded", 1, [&] {
             d::RebuiltInputLimits limits;
             limits.retained_bytes = 1;
             (void)d::capture_rebuilt_input(fixture.object_path, {}, nullptr, limits);
         }},
        {"src/diff_rebuilt_input.hpp", "Rebuilt input path budget exceeded", 1, [&] {
             d::RebuiltInputLimits limits;
             limits.retained_bytes = rebuilt_overhead + 1;
             (void)d::capture_rebuilt_input(fixture.object_path, {}, nullptr, limits);
         }},
        {"src/diff_rebuilt_input.hpp", "Rebuilt member selector budget exceeded", 1, [&] {
             d::RebuiltInputLimits limits;
             limits.retained_bytes = rebuilt_overhead + rebuilt_path_bytes + 1;
             (void)d::capture_rebuilt_input(fixture.object_path, std::string_view("ab"), nullptr, limits);
         }},
        {"src/diff_rebuilt_input.hpp", "Rebuilt member selector budget exceeded", 1, [&] {
             d::RebuiltInputLimits limits;
             limits.retained_bytes = rebuilt_overhead + rebuilt_path_bytes + 1;
             (void)d::capture_rebuilt_input(fixture.object_path, {}, nullptr, limits, "ab");
         }},
        {"src/diff_report_capture.hpp", "Report aggregate object budget exceeded", 1, [&] {
             Json row{{"diagnostics", Json::array()}};
             std::optional loaded{object};
             std::size_t bytes = 0;
             std::string type_failure;
             d::report_detail::admit_unit_object(row, loaded, bytes, [](std::size_t) { return 0; },
                                                type_failure, [](const d::Object& value) { return value; });
         }},
        {"src/diff_report_project.cpp", "Compiler-byte report retention exceeded", 1, {},
         "Refused before the first unit, so the whole report fails"},
        {"src/diff_report_project.cpp", "Storage limit for report PDB selections exceeded", 1, {},
         "Needs captured PDB inputs that fill the 512 MiB report limit", snapshot_uncached},
        {"src/diff_report_weak.cpp", "Report aggregate weak declaration count exceeded", 2, [&] {
             weak_merge(weak_records + 1, 0, 0);
         }},
        {"src/diff_report_weak.cpp", "Report aggregate expected weak declaration count exceeded", 2, [&] {
             weak_merge(0, weak_records + 1, 0);
         }},
        {"src/diff_report_weak.cpp", "Report aggregate weak declaration memory exceeded", 2, [&] {
             weak_merge(0, 0, 32ull * 1024 * 1024 + 1);
         }},
        {"src/resource_file.cpp", "Win32 RES input: memory limit exceeded", 1, [] {
             std::vector<std::byte> res(32);
             res[4] = std::byte{32};
             res[8] = res[9] = res[12] = res[13] = std::byte{0xff};
             ResourceFileLimits limits;
             limits.retained_bytes = 4096;
             (void)parse_resource_file(res, limits);
         }},
        {"src/diff_link_map.cpp", "The MAP input or the memory to read it exceeded the limit", 1, [] {
             d::LinkMapLimits limits;
             limits.input_bytes = 1;
             (void)d::parse_link_map(" Module\n", limits);
         }},
        {"src/diff_link_map.cpp", "Reading the input files exceeded the limit", 1, {}, not_report},
        {"src/diff_cli.cpp", "Linked inputs exceed the memory limit for raw comparison", 1, {}, not_report},
        {"src/diff_cli.cpp", "Linked mask sources exceed the raw comparison retention budget", 1, {}, not_report},
        {"src/diff_image_capture.cpp", "Image detail settings exceed the input budget", 1, {}, not_report},
        {"src/diff_image_capture.cpp", "Image input snapshot exceeds its retention budget", 1, {}, not_report},
        {"src/diff_image_capture.cpp", "Updating the image details exceeded the memory limit", 1, {}, not_report},
        {"src/diff_image_coverage.cpp", "Image coverage retention limit exceeded", 1, {}, not_report},
        {"src/diff_link_inputs.hpp", "invalid input budget", 1, {}, not_report},
        {"src/diff_link_inputs.hpp", "Reading all the inputs exceeded the limit", 2, {}, not_report},
        {"src/diff_link_layout.cpp", "Linked layout input or working retention limit reached", 1, {}, not_report},
        {"src/diff_link_objects.cpp", "aggregate object record limit exceeded", 2, {}, not_report},
        {"src/diff_link_objects.cpp", "aggregate relocation limit exceeded", 1, {}, not_report},
        {"src/diff_link_project.cpp", "invalid retention bound", 1, {}, not_report},
        {"src/diff_link_project.cpp", "retention bound exceeded", 1, {}, not_report},
        {"src/diff_link_symbol.cpp", "Reading link thunks exceeded the memory limit", 1, {}, not_report},
        {"src/diff_link_symbol_masks.cpp", "Linked symbol mask retention exceeded", 1, {}, not_report},
        {"src/diff_linked.cpp", "Reading the executable exceeded the input limit", 1, {}, not_report},
        {"src/diff_linked_workbench.cpp", "invalid retention budget", 1, {}, not_report},
        {"src/diff_linked_workbench.cpp", "Linked exe: reading the inputs would exceed the memory limit", 1, {}, not_report},
        {"src/diff_linked_workbench.cpp", "Linked exe: variant verification exceeds the memory limit", 1, {}, not_report},
        {"src/diff_linked_workbench.cpp", "Linked exe: the object and layout records exceed the memory limit", 1, {},
         not_report},
        {"src/diff_package.cpp", "memory limit exceeded", 1, {}, not_report},
        {"src/diff_package.cpp", "aggregate package input limit exceeded", 1, {}, not_report},
        {"src/diff_pe_import_order.cpp", "PE import order retention limit exceeded", 1, {}, not_report},
        {"src/diff_pe_imports.cpp", "Import record retention limit reached", 1, {}, not_report},
        {"src/diff_pe_resources.cpp", "Resource comparison retention limit reached", 1, {}, not_report},
        {"src/diff_resource_input_manifest.cpp", "invalid input budget", 1, {}, not_report},
        {"src/diff_resource_input_manifest.cpp", "Resource input manifest parse exceeds the input budget", 1, {}, not_report},
        {"src/diff_resource_input_manifest.cpp", "Reading resource inputs exceeded the memory limit", 1, {}, not_report},
        {"src/diff_resource_input_manifest.cpp", "Resource input aggregate record limit exceeded", 1, {}, not_report},
        {"src/diff_thunks.cpp", "Link thunks: reading imports would exceed the memory limit", 1, {}, not_report},
        {"src/diff_thunks.cpp", "Link thunks: import catalog retention budget exceeded", 1, {}, not_report},
        {"src/diff_thunks.cpp", "The input exceeded its read limit", 1, {}, not_report},
    };
    std::map<std::pair<std::string, std::string>, std::size_t> listed;
    for (const auto& producer : producers) {
        require(producer.hit || !producer.not_run.empty(), "A listed producer has no hit and no reason");
        listed[{std::string(producer.file), std::string(producer.message)}] += producer.uses;
    }
    const auto found = marked_messages_in_source();
    std::string mismatch;
    for (const auto& [key, uses] : found)
        if (const auto at = listed.find(key); at == listed.end() || at->second != uses)
            mismatch += "\n  " + key.first + ": \"" + key.second + "\" is marked " + std::to_string(uses) + " times";
    for (const auto& [key, uses] : listed)
        if (const auto at = found.find(key); at == found.end() || at->second != uses)
            mismatch += "\n  " + key.first + ": \"" + key.second + "\" is listed " + std::to_string(uses) + " times";
    require(mismatch.empty(), "The shared-input producers in the source and in this table differ:" + mismatch);
    // Positive control: with no refusal, the same fixture and options store the unit, and the next run reuses
    // it. Without this, the runs below that reuse nothing would prove nothing about the marker.
    {
        options.unit_cache = directory / "cache-control";
        NativeTaskControl control;
        std::size_t parses = 0;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "diff-coff-parse")
                ++parses;
        };
        const auto first = d::project_report(model, image, options, &control);
        const auto parsed_first = parses;
        const auto second = d::project_report(model, image, options, &control);
        require(parsed_first > 0 && first.reused_units == 0 && second.reused_units == 1 && parses == parsed_first &&
                    fs::exists(*options.unit_cache),
                "The fixture did not cache its unit, so the refusals below prove nothing");
    }
    // Each hit with no not_cached reason runs the real producer's refusal through the report's object read: the
    // COFF parse callback inside that read calls the producer and passes on its refusal, and the report records
    // it as the unit's diagnostic, as it does when a limit that earlier units used up refuses the unit. The
    // report must keep the unit out of the cache and compare it again on the next run, whatever the wording is.
    for (const auto& producer : producers) {
        if (!producer.hit)
            continue;
        const auto name = std::string(producer.file) + ": " + std::string(producer.message);
        if (!producer.not_cached.empty()) {
            bool refused = false;
            try {
                producer.hit();
            } catch (const std::exception& e) {
                const std::string_view what = e.what();
                refused = what.find(producer.message) != std::string_view::npos &&
                          what.find(d::shared_input_limit_marker) != std::string_view::npos;
                require(refused, "The limit in " + name + " was not reached: " + e.what());
            }
            require(refused, "The limit in " + name + " was not reached");
            continue;
        }
        options.unit_cache = directory / ("cache-" + std::to_string(&producer - producers.data()));
        NativeTaskControl control;
        std::size_t attempts = 0;
        control.progress = [&](const NativeTaskProgress& progress) {
            if (progress.phase == "diff-coff-parse") {
                ++attempts;
                try {
                    producer.hit();
                } catch (const std::exception& e) {
                    const std::string_view what = e.what();
                    require(what.find(producer.message) != std::string_view::npos &&
                                what.find(d::shared_input_limit_marker) != std::string_view::npos,
                            "The limit in " + name + " was not reached: " + e.what());
                    throw;
                }
                require(false, "The limit in " + name + " was not reached");
            }
        };
        const auto first = d::project_report(model, image, options, &control);
        const auto second = d::project_report(model, image, options, &control);
        require(attempts == 2 && first.reused_units == 0 && second.reused_units == 0 && first.json == second.json
                    && !fs::exists(*options.unit_cache),
                "A unit refused by the limit in " + name + " was cached");
    }
}
void child_mask_capture()
{
    using namespace d::report_detail;
    d::SymbolInput target, base;
    target.address = 0x401000;
    target.name = base.name = "Embedded";
    target.native_symbol = "embedded";
    target.storage = base.storage = d::Storage::Code;
    target.extent_source = base.extent_source = d::ExtentSource::Mapping;
    target.bytes = {std::byte{0xc3}, std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{0x90}};
    base.bytes = {std::byte{0xc3}, std::byte{0x90}, std::byte{1},   std::byte{9},
                  std::byte{3},    std::byte{4},    std::byte{0x90}};
    target.size = 6;
    base.size = 7;
    target.storage_ranges = {{1, 4, d::StorageRangeKind::Data}};
    base.storage_ranges = {{2, 4, d::StorageRangeKind::Data}};
    d::CompareOptions options;
    options.target_masks = {{2, 1}};
    options.base_masks = {{3, 1}};
    options.mask_settings_resolved = true;
    Capture capture(sha256("masked child capture"), 0x400000, nullptr, nullptr);
    ComparisonUnit unit{"unit", "module", "Unit", "unit.obj", {}, {}, {}};
    const auto parent =
        capture.initial(unit, "definition:embedded", "embedded", "Embedded", "text", "embedded", d::ReportKind::Code);
    capture.owned_ranges(unit, target, base, parent, &options);
    require(capture.entries.size() == 1, "Child capture omitted or duplicated owned storage");
    const auto& child = capture.entries.front();
    require(child.mask && child.mask->target_exclusions.size() == 1 &&
                child.mask->target_exclusions[0].start == target.address + 2 &&
                child.value["mask_parent_offsets"]["target"] == 1 && child.value["mask_parent_offsets"]["base"] == 2 &&
                child.value["strict_percent"] == 75 && child.value["masked_measures"]["strict_percent"] == 100,
            "Child capture borrowed the opposite offset or lost raw/effective data measures");
}
void recovered_switch_report(const fs::path& directory)
{
    const auto fixture = testing::linked_switch_fixture();
    auto project = testing::lifecycle_switch_project(fixture.image);
    // The mapping records the whole function. Only its bytes identify the inline table and padding.
    project.symbols.resize(1);
    project.symbols.front().size = 44;
    project.references.front().target_id = "function";
    project.references.front().addend = 36;
    const auto root = directory / "switch-project";
    save_project_new(project, root);
    d::ProjectReportOptions options;
    options.unit = "module";
    options.rebuilt_object = directory / "switch.obj";
    write(*options.rebuilt_object, fixture.coff_bytes);
    const auto report = d::project_report(load_project_read_view(root), fixture.image, options);
    require(report.totals.fully_matched && report.totals.code.matched_bytes == 34 &&
                report.totals.data.matched_bytes == 8 && report.totals.padding_bytes == 2 &&
                report.totals.denominator == 42,
            "Recovered switch storage was counted as code or lost from the report");
}
void one_sided_padding_layout()
{
    using namespace d::report_detail;
    ComparisonUnit unit{"unit","module","Unit","unit.obj",{},{},{}};
    d::SymbolInput padded;padded.name="Function";padded.native_symbol="function";padded.address=0x401000;
    padded.storage=d::Storage::Code;padded.extent_source=d::ExtentSource::Mapping;
    padded.bytes={std::byte{0xc3},std::byte{0xcc},std::byte{0xcc}};padded.size=3;
    padded.storage_ranges={{1,2,d::StorageRangeKind::Padding}};
    auto plain=padded;plain.size=1;plain.bytes.resize(1);plain.storage_ranges.clear();
    const auto measure=[&](const d::SymbolInput& target,const d::SymbolInput& base,d::PaddingPolicy policy) {
        Capture capture(sha256("one-sided padding"),0x400000,nullptr,nullptr);capture.comparison.padding=policy;
        auto parent=capture.initial(unit,"definition:function","function","Function","text","function",d::ReportKind::Code);
        capture.measured(parent,target,base,d::compare(target,base,capture.comparison));
        capture.owned_ranges(unit,target,base,parent);capture.append(std::move(parent));
        return capture.summarize();
    };
    for(bool reverse:{false,true})for(auto policy:{d::PaddingPolicy::Ignore,d::PaddingPolicy::Report,d::PaddingPolicy::Objdiff}) {
        const auto report=reverse?measure(plain,padded,policy):measure(padded,plain,policy);
        require(report.threshold_ready && report.totals.analysis_complete && report.totals.extent_confirmed &&
                    report.totals.code.target_bytes==1,"One-sided padding became missing input or a missing logical definition");
        if(policy==d::PaddingPolicy::Objdiff)
            require(report.totals.denominator==3 && report.totals.strict_percent &&
                        std::abs(*report.totals.strict_percent-100.0/3)<1e-8 && !report.totals.fully_matched,
                    "Include-captured policy lost one-sided padding bytes");
        else require(report.totals.denominator==1 && report.totals.padding_bytes==2 && report.totals.strict_percent==100 &&
                         report.totals.fully_matched==(policy==d::PaddingPolicy::Ignore),
                     "Ignore/Report did not distinguish content from one-sided layout findings");
    }
    padded.storage_ranges[0].kind=d::StorageRangeKind::Data;
    const auto missing_data=measure(padded,plain,d::PaddingPolicy::Ignore);
    require(!missing_data.threshold_ready && !missing_data.totals.analysis_complete && missing_data.totals.data.target_bytes==2,
            "Padding policy excused missing owned data evidence");
}
void padding_only_capture()
{
    using namespace d::report_detail;
    Capture capture(sha256("padding-only-report"), 0, nullptr, nullptr);
    ComparisonUnit unit{"unit", "module", "Unit", "unit.obj", {}, {}, {}};
    d::SymbolInput target; target.storage=d::Storage::Code; target.size=2;
    target.bytes={std::byte{0xcc},std::byte{0xcc}}; target.extent_source=d::ExtentSource::Mapping;
    target.storage_ranges={{0,2,d::StorageRangeKind::Padding}};
    auto base=target;base.bytes={std::byte{0x90},std::byte{0x90}};
    auto result=d::compare(target,base);
    require(result.policy && !d::strict_score(result),"Padding-only capture fixture manufactured content");
    auto entry=capture.initial(unit,"padding-only","symbol","Symbol","section","symbol",d::ReportKind::Code);
    capture.measured(entry,target,base,result);capture.append(std::move(entry));
    const auto summary=capture.summarize(false);
    require(summary.totals.denominator==0 && !summary.totals.strict_percent && summary.totals.analysis_complete &&
                summary.totals.extent_confirmed && !summary.totals.fully_matched &&
                summary.totals.states[static_cast<unsigned>(d::ReportState::PaddingOnly)]==1,
            "Padding-only report fabricated a content match or refused valid empty coverage");
    require(summary.records.back()["strict_percent"].is_null() && summary.records.back()["state"]=="padding-only",
            "Padding-only JSON lost null content score");
}
void large_unknown_extent(const fs::path& directory)
{
    // Grow only the last PE section. All bytes are generated data, never run.
    constexpr std::uint32_t extent = 1024 * 1024 + 0x100;
    testing::SyntheticPe builder;
    builder.imports = false;
    builder.declare_table = false;
    auto bytes = builder.build();
    bytes.resize(0x800 + extent + 0x100, std::byte{0x5a});
    testing::put_section(bytes, 2, ".data", 0x3000, extent + 0x100, 0x800, extent + 0x100, 0xc0000040);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, 0x104000);
    const auto image = parse_pe(bytes);
    write(directory / "large-original.exe", bytes);
    auto project = create_project(image, "Large report data", "original.exe");
    const auto section =
        std::ranges::find_if(project.sections, [](const auto& value) { return value.start.value == 0x3000; });
    require(section != project.sections.end(), "Missing large synthetic section");
    project.modules = {{"unit", "Large", "large.obj", "modules/unit.toml"}};
    project.contributions = {{"data", "unit", section->id, Rva{0x3100}, extent, SectionKind::Data, 4}};
    project.symbols = {{"large", "_Large", {}, "data", Rva{0x3100}, SymbolBinding::External, SymbolKind::Data, {}}};
    const auto root = directory / "large-project";
    save_project_new(project, root);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = directory / "large-missing.obj";
    const auto report = d::project_report(load_project_read_view(root), image, options);
    require(report.totals.data.target_bytes == extent && report.totals.denominator == extent &&
                report.totals.symbols == 1 && report.totals.data.matched_bytes == 0 &&
                report.totals.strict_percent == 0 && !report.totals.analysis_complete && !report.threshold_ready,
            "Preview admission erased a large inferred allocation from report coverage");
    const auto model = load_project_read_view(root);
    Listing listing(model, &image);
    d::ProjectSymbolBounds bounds;
    bool refused = false;
    try {
        (void)d::project_symbol_input(model, image, listing, "large", {}, nullptr, true, {}, {}, &bounds);
    } catch (const ValidationError&) {
        refused = true;
    }
    require(refused && bounds.available && bounds.size == extent && bounds.address == 0x403100,
            "Preview capture widened or lost its already observed geometry");
    const auto full = d::project_symbol_input(model, image, listing, "large", {}, nullptr, true, {},
                                              d::ProjectCaptureLimits::batch());
    require(full.size == extent && full.bytes.size() == extent && full.extent_source == d::ExtentSource::Inferred,
            "Batch capture retained the GUI preview cap or invented an extent proof");
    const auto object =
        emit_coff(
            ExportPlan({{"data", ".data", Rva{0x3100}, 4, SectionKind::Data,
                         InitializedData{image.read(Rva{0x3100}, extent)}}},
                       {{"large", "_Large", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
                       {}))
            .bytes;
    const auto object_path = directory / "large.obj";
    write(object_path, object);
    options.rebuilt_object = object_path;
    const auto compared = d::project_report(model, image, options);
    require(compared.totals.data.target_bytes == extent && compared.totals.denominator == extent &&
                compared.totals.analysis_complete && compared.totals.strict_percent == 100 &&
                !compared.threshold_ready && !compared.totals.extent_confirmed &&
                compared.totals.data.matched_bytes == 0,
            "Large inferred data was not fully compared or was promoted to a known extent");
    options.original_image_byte_limit = 1024 * 1024;
    const auto limited = d::project_report(model, image, options);
    const auto json = Json::parse(limited.json);
    require(limited.totals.data.target_bytes == extent && limited.totals.strict_percent == 0 &&
                !limited.totals.analysis_complete && !limited.threshold_ready && json["symbols"].size() == 1 &&
                json["symbols"][0]["target_bounds_available"] == true && json["symbols"][0]["target_bytes"] == extent &&
                json["symbols"][0]["target_rva"] == 0x3100 && json["symbols"][0]["base_bytes"] == extent &&
                json["symbols"][0]["comparison_available"] == false &&
                json["settings"]["original_capture_limits"]["initialized_bytes"] == 1024 * 1024,
            "Admission refusal dropped known original coverage or fabricated comparable rebuilt bytes");
    auto body = image.read(Rva{0x3100}, extent);
    body.insert(body.end(), 32, std::byte{0x61});
    const auto wider =
        emit_coff(
            ExportPlan({{"data", ".data", Rva{0x3100}, 4, SectionKind::Data, InitializedData{body}}},
                       {{"large", "_Large", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
                       {}))
            .bytes;
    write(object_path, wider);
    const auto limited_wider = d::project_report(model, image, options);
    require(limited_wider.totals.symbols == 1 && limited_wider.totals.data.target_bytes == extent &&
                limited_wider.totals.data.base_only_bytes == 32 && limited_wider.totals.denominator == extent + 32 &&
                limited_wider.totals.strict_percent == 0 && !limited_wider.threshold_ready,
            "Refused capture duplicated its counterpart or lost independently captured rebuilt-only bytes");
    write(object_path, object);
    options.original_image_byte_limit = d::ProjectCaptureLimits::maximum_bytes + 1;
    refused = false;
    try {
        (void)d::project_report(model, image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    require(refused, "Report accepted an unsupported original-image byte limit");
    bounds.available = true;
    bounds.size = 99;
    refused = false;
    try {
        (void)d::project_symbol_input(model, image, listing, "large", "wrong", nullptr, true, {}, {}, &bounds);
    } catch (const ValidationError&) {
        refused = true;
    }
    require(refused && !bounds.available && bounds.size == 0, "Rejected selection retained stale capture bounds");
    auto known = project;
    known.symbols.front().size = extent;
    const auto known_root = directory / "large-known-project";
    save_project_new(known, known_root);
    auto known_object = object;
    const auto parsed = d::parse_coff(known_object);
    const auto section_symbol =
        std::ranges::find_if(parsed.symbols(), [](const auto& value) { return value.section_symbol; });
    require(section_symbol != parsed.symbols().end(), "Missing generated large section symbol");
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<std::uint32_t>(known_object[8 + n]) << (8 * n);
    known_object[20 + 36 + 1] |= std::byte{0x10};
    known_object[table + section_symbol->raw_index * 18 + 18 + 14] = std::byte{2};
    const auto known_object_path = directory / "large-known.obj";
    write(known_object_path, known_object);
    options.original_image_byte_limit = d::ProjectCaptureLimits::maximum_bytes;
    options.rebuilt_object = known_object_path;
    const auto exact = d::project_report(load_project_read_view(known_root), image, options);
    require(exact.threshold_ready && exact.totals.fully_matched && exact.totals.data.target_bytes == extent &&
                exact.totals.data.matched_bytes == extent && exact.totals.matched_symbols == 1,
            "Established large data did not compare completely against independent COFF bounds");
    require(model.work_stats().legacy_materializations == 0, "Large report capture flattened the retained mapping");
}
void record_scopes(const fs::path& directory)
{
    testing::DiffRecordFixture fixture(directory / "records");
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    const auto before = read_binary(fixture.object_path);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.object_path;
    const auto report = d::project_report(model, image, options);
    const auto json = Json::parse(report.json);
    require(json["settings"]["weak_reference_rules"]["version"] == d::weak_reference_rule_version
        && json["settings"]["weak_reference_rules"]["resolver_contracts"] == true
        && json["settings"]["weak_reference_rules"]["link_resolution"] == false
        && json["settings"]["weak_reference_rules"]["native_projections"] == true,
        "Report omitted the effective weak-reference policy");
    require(report.totals.data.target_bytes == 32 && report.totals.denominator == 32 &&
                report.totals.data.matched_bytes == 16 && report.totals.symbols == 1 &&
                report.totals.matched_symbols == 1 && report.totals.strict_percent == 50 &&
                report.totals.analysis_complete && !report.totals.extent_confirmed && !report.threshold_ready &&
                report.totals.probable_padding_bytes == 0 && report.totals.padding_bytes == 0,
            "Record scope lost unclassified coverage or promoted it to another exact definition");
    require(json["symbols"].size() == 2 && json["settings"]["data_record_scope_version"] == 2 &&
                json["settings"]["rebuilt_record_profile"].is_null() &&
                json["capabilities"]["data_record_scopes"] == true,
            "Record report omitted independent scope semantics");
    const auto& context = json["symbols"][0];
    const auto& record = json["symbols"][1];
    require(record["id"] == "definition:record" && record["state"] == "exact" && record["count_symbol"] == true &&
                record["target_bytes"] == 16 && record["base_bytes"] == 16 && !record.contains("rows") &&
                record["data_record_scope"]["target"]["allocation_bytes"] == 32 &&
                record["data_record_scope"]["base"]["profile"].is_null() && context["definition_id"] == record["id"] &&
                context["unclassified"] == true && context["count_symbol"] == false &&
                context["state"] == "extent-unconfirmed" && context["target_rva"] == 0x2110 &&
                context["coverage_target_bytes"] == 16 && context["base_bytes"] == 0,
            "Record/context identity, extent, source coordinates or zero-row measures are incorrect");
    auto refused_options = options; refused_options.original_image_reference_limit = 0;
    const auto refused = d::project_report(model, image, refused_options); const auto refused_json = Json::parse(refused.json);
    require(refused.totals.data.target_bytes == 32 && refused.totals.denominator == 32 && refused.totals.symbols == 1 &&
                refused.totals.data.matched_bytes == 0 && !refused.totals.analysis_complete && !refused.threshold_ready &&
                refused_json["symbols"].size() == 1 && refused_json["symbols"][0]["comparison_available"] == false,
            "Reference admission lost allocation geometry, pairing or refusal state");
    auto shown = options;
    shown.row_limit = 100;
    const auto displayed = d::project_report(model, image, shown);
    const auto displayed_json = Json::parse(displayed.json);
    require(displayed.totals.denominator == report.totals.denominator &&
                displayed.totals.strict_percent == report.totals.strict_percent &&
                !displayed_json["symbols"][0]["rows"].empty() && !displayed_json["symbols"][1]["rows"].empty(),
            "Report row budget changed record/context measurements");
    options.rebuilt_object = fixture.wide_path;
    const auto wider = d::project_report(model, image, options);
    const auto wide = Json::parse(wider.json);
    const auto& tail = wide["symbols"][1]["base_only_coordinates"];
    require(wider.totals.data.target_bytes == 32 && wider.totals.data.base_only_bytes == 8 &&
                wider.totals.denominator == 40 && wider.totals.strict_percent == 40 &&
                wider.totals.matched_symbols == 0 && tail["space"].get<std::string>().starts_with("object:") &&
                tail["ranges"][0]["offset"] == 16 && tail["ranges"][0]["size"] == 8 &&
                wide["symbols"][1]["base_bytes"] == 24,
            "Original RTTI profile trimmed rebuilt bounds or lost COFF base-only geometry");
    // Nonzero COFF symbol offsets must rebase both base-only coverage and
    // exclusions. Original-image addresses cannot identify these bytes.
    testing::DiffRecordFixture shifted(directory / "record-shifted", 8);
    auto shifted_project = load_project_snapshot(shifted.root).project();
    DiffMask base_mask;
    base_mask.id = "base-tail";
    base_mask.image_sha256 = image.sha256();
    base_mask.unit = "unit";
    base_mask.symbol = "record";
    base_mask.offset = 16;
    base_mask.size = 8;
    base_mask.side = DiffMaskSide::Base;
    base_mask.note = "Reviewed rebuilt-only object bytes";
    shifted_project.diff_configuration = with_diff_mask({}, base_mask);
    const auto shifted_root = directory / "record-shifted-masked";
    save_project_new(shifted_project, shifted_root);
    options.rebuilt_object = shifted.wide_path;
    const auto shifted_report = d::project_report(load_project_read_view(shifted_root), image, options);
    const auto shifted_json = Json::parse(shifted_report.json);
    require(shifted_json["symbols"][1]["base_only_coordinates"]["ranges"][0]["offset"] == 24 &&
                shifted_report.totals.denominator == 40 && shifted_report.effective_totals &&
                shifted_report.effective_totals->denominator == 32 &&
                shifted_json["mask_coverage"]["base_only_excluded_bytes"] == 8 &&
                shifted_json["mask_coverage"]["target_excluded_bytes"] == 0,
            "Nonzero COFF offsets misaligned record tail coverage and masks");
    auto project = load_project_snapshot(fixture.root).project();
    const auto selected = std::ranges::find(project.symbols, "record", &ProjectSymbol::id);
    require(selected != project.symbols.end(), "Missing record fixture definition");
    auto alias = *selected;
    alias.id = "alias";
    project.symbols.push_back(alias);
    const auto conflict_root = directory / "record-conflict";
    save_project_new(project, conflict_root);
    options.rebuilt_object = fixture.object_path;
    const auto conflict = d::project_report(load_project_read_view(conflict_root), image, options);
    const auto conflicting = Json::parse(conflict.json);
    if (conflicting["symbols"].size() != 4 || conflict.totals.data.target_bytes != 32 ||
        conflict.totals.data.matched_bytes != 0 || conflict.totals.strict_percent != 0)
        std::cerr << conflict.json;
    require(conflicting["symbols"].size() == 4 && conflict.totals.data.target_bytes == 32 &&
                conflict.totals.data.matched_bytes == 0 && conflict.totals.strict_percent == 0 &&
                !conflict.threshold_ready,
            "Competing record aliases duplicated coverage or retained exact credit");
    for (const auto& scope : conflicting["symbols"])
        require(scope["state"] == "incomplete" && scope["pairing_conflict"] == true,
                "Pairing invalidation missed a derived record context");
    project = load_project_snapshot(fixture.root).project();
    project.diff_configuration = parse_diff_configuration(
        {{"diff/ignored.csv", "id,unit,target,note\nexclude,unit,record,Reviewed record exclusion\n"}});
    const auto ignored_root = directory / "record-ignored";
    save_project_new(project, ignored_root);
    const auto ignored = d::project_report(load_project_read_view(ignored_root), image, options);
    require(ignored.totals.data.target_bytes == 0 && ignored.totals.symbols == 0 && ignored.totals.dispositions[1] == 2,
            "Unclassified context escaped the record's disposition");
    project = load_project_snapshot(fixture.root).project();
    DiffMask mask;
    mask.id = "context";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 16;
    mask.size = 16;
    mask.note = "Reviewed unclassified allocation";
    project.diff_configuration = with_diff_mask({}, mask);
    const auto masked_root = directory / "record-masked";
    save_project_new(project, masked_root);
    const auto masked = d::project_report(load_project_read_view(masked_root), image, options);
    const auto masked_json = Json::parse(masked.json);
    require(masked.totals.denominator == 32 && masked.totals.strict_percent == 50 && masked.effective_totals &&
                masked.effective_totals->denominator == 16 && masked.effective_totals->strict_percent == 100 &&
                !masked.threshold_ready && !masked.effective_totals->extent_confirmed &&
                masked_json["mask_coverage"]["target_excluded_bytes"] == 16 &&
                masked_json["masks"]["definitions"][0]["usefulness"] == "covers-difference",
            "Record-context masks changed raw geometry, repaired uncertainty or used narrowed usefulness");
    options.rebuilt_object = directory / "record-missing.obj";
    const auto missing = d::project_report(model, image, options);
    require(missing.totals.data.target_bytes == 32 && !missing.totals.analysis_complete && !missing.threshold_ready,
            "Missing rebuilt input erased original allocation coverage");
    require(model.work_stats().legacy_materializations == 0 && read_binary(fixture.object_path) == before,
            "Record report flattened the mapping or changed the rebuilt object");
}
void tests(const fs::path& directory)
{
    large_unknown_extent(directory);
    record_scopes(directory);
    recovered_switch_report(directory);
    one_sided_padding_layout();
    padding_only_capture();
    unit_scoped_conflicts();
    child_mask_capture();
    const auto simple = directory / "simple";
    require(fs::create_directory(simple), "Cannot create simple fixture");
    testing::DiffFixture fixture(simple);
    auto model = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.object_path;
    auto report = d::project_report(model, image, options);
    auto json = Json::parse(report.json);
    require(report.threshold_ready && report.totals.fully_matched && report.totals.code.target_bytes == 6 &&
                report.totals.code.matched_bytes == 6 && report.totals.denominator == 6 &&
                report.totals.strict_percent == 100,
            "Exact saved report lost code or coverage");
    require(json["schema"] == "diffzilla.diff-report" && json["project"]["id"] == model.id() &&
                json["project"]["mapping_digest"] == model.mapping_digest() && json["symbols"].size() == 1 &&
                json["symbols"][0]["symbol_id"] == "entry" && json["symbols"][0]["row_count"] == 2 &&
                json["symbols"][0]["rows_complete"] == false && json["settings"]["row_limit"] == 0,
            "Report identity or zero-row semantics lost");
    require(model.work_stats().legacy_materializations == 0, "Report flattened the mapping");
    auto limited_options = options;
    limited_options.instruction_limit = 1;
    const auto limited = d::project_report(model, image, limited_options);
    const auto limited_json = Json::parse(limited.json);
    require(!limited.threshold_ready && !limited.totals.analysis_complete && limited.totals.code.target_bytes == 6 &&
                limited.totals.strict_percent == 0 && limited_json["symbols"][0]["analysis_complete"] == false,
            "Work-limited report dropped unprocessed target bytes or credited its prefix");
    auto callback_model = model;
    NativeTaskControl progress;
    progress.progress = [&](const NativeTaskProgress&) { callback_model = ProjectReadView{}; };
    const auto retained = d::project_report(callback_model, image, options, &progress);
    require(!callback_model.valid() && retained.totals.fully_matched,
            "Report progress callback changed its retained model");
    auto base = read_binary(fixture.object_path);
    const auto parsed = d::parse_coff(base);
    base[parsed.sections()[0].raw_offset + 1] = std::byte{2};
    write(fixture.object_path, base);
    report = d::project_report(model, image, options);
    require(report.threshold_ready && *report.totals.strict_percent < 100 && report.totals.code.matched_bytes == 0,
            "Changed code was credited as fully matched");
    base[parsed.sections()[0].raw_offset + 1] = std::byte{1};
    write(fixture.object_path, base);
    auto other = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}}},
        {{"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}}, {}));
    write(fixture.object_path, other.bytes);
    report = d::project_report(model, image, options);
    json = Json::parse(report.json);
    require(!report.threshold_ready && report.totals.states[static_cast<unsigned>(d::ReportState::TargetOnly)] == 1 &&
                report.totals.states[static_cast<unsigned>(d::ReportState::BaseOnly)] == 1 &&
                report.totals.strict_percent == 0,
            "Unpaired definitions were hidden");
    write(fixture.object_path, base);
    auto duplicate = load_project_snapshot(fixture.root).project();
    auto symbol = duplicate.symbols.front();
    symbol.id = "alias";
    duplicate.symbols.push_back(symbol);
    const auto duplicate_root = simple / "duplicate";
    save_project_new(duplicate, duplicate_root);
    report = d::project_report(load_project_read_view(duplicate_root), image, options);
    require(!report.threshold_ready && report.totals.code.target_bytes == 6 && report.totals.code.matched_bytes == 0 &&
                report.totals.strict_percent == 0,
            "One rebuilt definition satisfied competing required symbols");
    const auto duplicate_report = Json::parse(report.json);
    for (const auto& entry : duplicate_report.at("symbols"))
        require(entry["analysis_complete"] == false, "Pairing-conflict record disagrees with summary");
    auto ignored = load_project_snapshot(fixture.root).project();
    ignored.diff_configuration =
        parse_diff_configuration({{"diff/ignored.csv", "id,unit,target,note\nignore,unit,entry,Reviewed exclusion\n"}});
    const auto ignored_root = simple / "ignored";
    save_project_new(ignored, ignored_root);
    report = d::project_report(load_project_read_view(ignored_root), image, options);
    require(report.totals.dispositions[1] == 1 && !report.totals.strict_percent && !report.threshold_ready,
            "Ignored definition contributed active progress");
    options.rebuilt_object = simple / "absent.obj";
    report = d::project_report(model, image, options);
    require(!report.threshold_ready && !report.totals.analysis_complete && report.totals.code.target_bytes == 6,
            "Unavailable object erased target coverage");
    const auto routed = directory / "routed";
    require(fs::create_directory(routed), "Cannot create routing fixture");
    testing::DiffRoutingFixture routing(routed);
    const auto routing_model = load_project_read_view(routing.root);
    const auto routing_image = load_pe(routing.image_path);
    report = d::project_report(routing_model, routing_image);
    json = Json::parse(report.json);
    require(report.totals.code.target_bytes == 30 && report.totals.code.matched_bytes == 30 &&
                report.totals.data.target_bytes == 8 && report.totals.symbols == 10 && json["units"].size() == 2,
            "Folded copies inflated report coverage");
    const auto object_path = routing.package / "objects/other.obj";
    base = read_binary(object_path);
    const auto object = d::parse_coff(base);
    const auto caller = *d::find_definition(object, "_caller-b");
    const auto& definition = object.symbols()[caller];
    base[object.sections()[*definition.section].raw_offset + definition.value + 1] = std::byte{1};
    write(object_path, base);
    report = d::project_report(routing_model, routing_image);
    require(report.totals.code.target_bytes == 30 && report.totals.code.matched_bytes == 24 &&
                *report.totals.strict_percent < 100,
            "Matching folded copy hid a failing required occurrence");
    require(routing_model.work_stats().legacy_materializations == 0, "Folded report flattened mapping");
    auto masked_routing = load_project_snapshot(routing.root).project();
    DiffMask decision;
    decision.id = "mask-a";
    decision.image_sha256 = routing_image.sha256();
    decision.unit = "unit-a";
    decision.symbol = "caller-a-copy";
    decision.offset = 1;
    decision.size = 4;
    decision.note = "Reviewed caller field";
    masked_routing.diff_configuration = with_diff_mask(masked_routing.diff_configuration, decision);
    const auto first_mask_root = routed / "masked-a";
    save_project_new(masked_routing, first_mask_root);
    const auto first_mask = d::project_report(load_project_read_view(first_mask_root), routing_image);
    auto masked_json = Json::parse(first_mask.json);
    require(first_mask.effective_totals &&
                first_mask.effective_totals->code.strict_weight < first_mask.effective_totals->code.target_bytes &&
                masked_json["mask_coverage"]["target_excluded_bytes"] == 0 &&
                masked_json["mask_coverage"]["scoped_target_excluded_bytes"] == 4,
            "One masked folded occurrence hid an unmasked failing copy");
    decision.id = "mask-b";
    decision.unit = "unit-b";
    decision.symbol = "caller-b-copy";
    masked_routing.diff_configuration = with_diff_mask(masked_routing.diff_configuration, decision);
    const auto both_mask_root = routed / "masked-both";
    save_project_new(masked_routing, both_mask_root);
    const auto both_mask = d::project_report(load_project_read_view(both_mask_root), routing_image);
    masked_json = Json::parse(both_mask.json);
    require(both_mask.effective_totals &&
                both_mask.effective_totals->code.strict_weight == both_mask.effective_totals->code.target_bytes &&
                masked_json["mask_coverage"]["target_excluded_bytes"] == 4 &&
                masked_json["mask_coverage"]["scoped_target_excluded_bytes"] == 8 &&
                masked_json["masks"]["resolved_own_target_bytes"] == 4,
            "Masked folded copies inflated physical exclusions or lost their effective density");
    duplicate.diff_configuration =
        with_diff_mask({}, DiffMask{"conflict", image.sha256(), "unit", "entry", DiffMaskLocation::Symbol, 0, 6,
                                    DiffMaskSide::Both, DiffMaskKind::Unsolved, "Pairing remains unresolved"});
    const auto conflict_root = simple / "masked-conflict";
    save_project_new(duplicate, conflict_root);
    auto conflict_options = limited_options;
    conflict_options.instruction_limit = 100000;
    const auto conflict = d::project_report(load_project_read_view(conflict_root), image, conflict_options);
    require(!conflict.threshold_ready && !conflict.totals.analysis_complete,
            "Masks repaired an ambiguous required pairing");

    const auto views = directory / "views";
    require(fs::create_directory(views), "Cannot create view fixture");
    const auto view_image = testing::diff_data_view_image();
    const auto view_project = testing::diff_data_view_project(view_image);
    const auto view_root = views / "project";
    save_project_new(view_project, view_root);
    const auto packet = views / "package";
    export_project(load_project_snapshot(view_root), view_image, packet);
    const auto view_model = load_project_read_view(view_root);
    d::ProjectReportOptions view_options;
    view_options.rebuilt_root = packet / "objects";
    const auto view_report = d::project_report(view_model, view_image, view_options);
    const auto bss_image = testing::diff_data_view_image(true);
    auto bss_project = testing::diff_data_view_project(bss_image, true);
    DiffMask bss_mask;
    bss_mask.id = "bss";
    bss_mask.image_sha256 = bss_image.sha256();
    bss_mask.unit = "owner-module";
    bss_mask.symbol = "owner";
    bss_mask.size = 4;
    bss_mask.side = DiffMaskSide::Both;
    bss_mask.note = "No initialized BSS bytes";
    bss_project.diff_configuration = with_diff_mask({}, bss_mask);
    const auto bss_root = views / "bss-project";
    save_project_new(bss_project, bss_root);
    const auto bss_packet = views / "bss-package";
    export_project(load_project_snapshot(bss_root), bss_image, bss_packet);
    d::ProjectReportOptions bss_options;
    bss_options.rebuilt_root = bss_packet / "objects";
    const auto bss_report = d::project_report(load_project_read_view(bss_root), bss_image, bss_options);
    const auto bss_json = Json::parse(bss_report.json);
    require(!bss_report.effective_totals && bss_json["mask_coverage"]["target_excluded_bytes"] == 0 &&
                bss_json["masks"]["resolved_own_target_bytes"] == 0 &&
                bss_json["masks"]["resolved_own_base_bytes"] == 0 && bss_report.totals.data.target_bytes == 20,
            "BSS report masks invented initialized backing");

    require(view_report.totals.data.target_bytes == 20 && view_report.totals.dispositions[3] == 5,
            "Declared nested data views inflated physical coverage");
}
void local_settings_key_reports(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    const auto base = load_project_read_view(fixture.root);
    const auto image = load_pe(fixture.image_path);
    d::ProjectReportOptions options;
    options.rebuilt_object = fixture.object_path; options.unit = "unit";
    const auto key = d::project_report_cache_key(base, image, options, "synthetic-tool");
    const auto first = d::project_report(base, image, options);
    const auto local = parse_diff_configuration({}, "schema_version=1\n[criteria]\nstorage=false\n");
    { std::ofstream out(fixture.root / ".local/diff.toml", std::ios::binary); out << local.local_text(); }
    const auto changed = load_project_read_view(fixture.root);
    const auto other = d::project_report_cache_key(changed, image, options, "synthetic-tool");
    require(base.digest() == changed.digest() && base.mapping_digest() == changed.mapping_digest() && key && other && key != other,
        "Local criteria reused a Shared-only report cache key");
    const auto package = root / "package";
    export_project(load_project_snapshot(fixture.root), image, package);
    require(fs::exists(package / "export.toml") && !fs::exists(package / ".local"), "Package export copied This machine settings");
    const auto second = d::project_report(changed, image, options);
    require(Json::parse(second.json)["settings"]["configuration_sha256"] == local.digest()
        && Json::parse(second.json)["settings_sha256"] != Json::parse(first.json)["settings_sha256"], "Project report ignored local digest");
    options.preferences = DiffPreferences{};
    const auto overridden = Json::parse(d::project_report(changed, image, options).json);
    require(overridden["settings"]["criteria"]["storage"] == true
        && overridden["settings"]["preferences_source"] == "override",
        "Explicit project report preferences lost to This machine");

}

void linked_cli_preferences_override_this_machine(const fs::path& root)
{
    testing::emit_link_symbol_fixture(root);
    fs::create_directories(root / "project/.local");
    const std::string local="schema_version=1\n[criteria]\nname=false\n";
    { std::ofstream out(root / "project/.local/diff.toml", std::ios::binary); out << local; }
    const auto model=load_project_read_view(root / "project"); const auto original=load_pe(root / "original.exe");
    testing::LinkObjectsFixture fixture;
    const auto map=d::parse_link_map(fixture.map_text); const auto input=fixture.input();
    const auto placed=d::analyze_linked_objects(map,fixture.image,std::span(&input,1));
    const auto comparison=d::compare_selected_linked_symbol(model,original,fixture.image,placed,input.id,
        "entry","unit",{},model.diff_configuration(),{},0,{},nullptr,nullptr,DiffPreferences{});
    require(comparison.options.criteria.name && model.diff_configuration().local_text()==local,
        "Linked symbol CLI preferences override lost to This machine");
}

} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-large-fixture") {
            const auto root = fs::absolute(argv[2]);
            require(fs::create_directory(root), "Large fixture output must be a new directory");
            large_unknown_extent(root); return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"linked_cli_preferences_override_this_machine", [] { ::diffzilla::test::TempDir root; linked_cli_preferences_override_this_machine(root.path() / "linked"); }},
        {"local_settings_key_reports", [] { ::diffzilla::test::TempDir root; local_settings_key_reports(root.path()); }},
        {"shared_input_limits_do_not_cache_units", [] { ::diffzilla::test::TempDir root; shared_input_limits_do_not_cache_units(root.path() / "input-limits"); }},
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
    });
}
