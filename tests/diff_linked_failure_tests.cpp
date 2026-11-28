// Parse the fixture before Windows headers can define the legacy pascal macro.
#include "diff_pdb_fixture.hpp"
#include "diffzilla/diff_linked.hpp"
#include "synthetic_pe.hpp"
#include "diff_pe_rules_fixture.hpp"
#include "diff_link_map_fixture.hpp"
#include "diff_link_objects_fixture.hpp"
#include "diff_link_objects_json.hpp"
#include "diff_link_inputs.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "allocation_counter.hpp"
#include "diff_linked_json.hpp"
#include "diff_report_project.hpp"
#include "diff_link_file_symbol_masks.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_pe_imports_fixture.hpp"
#include "diff_unit_type_snapshot.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <cstdio>
#include <exception>
#ifdef _MSC_VER
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")
#endif
#ifdef _DEBUG
#error Run linked comparison allocation injection only in Release.
#endif
namespace
{
using namespace diffzilla;
using namespace diffzilla::benchmark;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
std::uint64_t position = 0;
const char* active_sweep = "preparation";
void terminate_diagnostic() noexcept
{
    end_allocation_failure();
    end_allocations();
    std::fprintf(stderr, "Terminate in %s at allocation position %llu\n", active_sweep,
                 static_cast<unsigned long long>(position));
    if (const auto error = std::current_exception())
        try {
            std::rethrow_exception(error);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "Exception: %s\n", e.what());
        } catch (...) {
            std::fprintf(stderr, "Non-standard exception\n");
        }
#ifdef _MSC_VER
    const auto process = GetCurrentProcess();
    if (SymInitialize(process, nullptr, TRUE)) {
        void* frames[48];
        const auto count = CaptureStackBackTrace(0, 48, frames, nullptr);
        alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO) + 1024]{};
        auto* symbol = reinterpret_cast<SYMBOL_INFO*>(storage);
        symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
        symbol->MaxNameLen = 1024;
        for (unsigned n = 0; n < count; ++n) {
            const auto address = reinterpret_cast<DWORD64>(frames[n]);
            DWORD64 displacement = 0;
            if (SymFromAddr(process, address, &displacement, symbol))
                std::fprintf(stderr, "%s + 0x%llx\n", symbol->Name, static_cast<unsigned long long>(displacement));
        }
        SymCleanup(process);
    }
#endif
    std::_Exit(134);
}
void need(bool value, const char* reason)
{
    if (!value)
        throw std::runtime_error(reason);
}
template <class Work, class Verify, class Unchanged>
void sweep(const char* label, Work work, Verify verify, Unchanged unchanged)
{
    if (const auto* only = std::getenv("DIFFZILLA_LINK_FAULT_ONLY"); only && std::string_view(only) != label)
        return;
    active_sweep = label;
    if (std::getenv("DIFFZILLA_LINK_FAULT_TRACE"))
        std::cerr << "baseline " << label << '\n';
    begin_allocations();
    auto baseline = work();
    const auto count = end_allocations().calls;
    verify(baseline);
    need(count > 0, "No fault positions observed");
    std::size_t refusals = 0;
    for (std::uint64_t n = 0; n < count; ++n) {
        position = n;
        std::optional<decltype(baseline)> value;
        if (std::getenv("DIFFZILLA_LINK_FAULT_TRACE"))
            std::cerr << "fault " << label << " " << n << '\n';
        fail_allocation_after(n);
        try {
            value = work();
        } catch (const std::bad_alloc&) {
        } catch (const ValidationError&) {
        } catch (const std::ios_base::failure&) {
        }
        need(end_allocation_failure(), "Allocation fault did not fire");
        if (value)
            verify(*value);
        else
            ++refusals;
        unchanged();
    }
    need(refusals > 0, "Fault sweep never refused work");
    verify(work());
    unchanged();
    std::cout << label << ": " << count << " positions; " << refusals << " refusals\n";
}
void run(const fs::path& root)
{
    const auto bytes = testing::SyntheticPe{}.build();
    auto changed = bytes;
    testing::put32(changed, testing::SyntheticPe::pe + 8, 0x12345678);
    const auto target = parse_pe(bytes), base = parse_pe(changed);
    d::LinkedOptions options;
    DiffMask m;
    m.id = "timestamp";
    m.image_sha256 = target.sha256();
    m.location = DiffMaskLocation::Rva;
    m.offset = testing::SyntheticPe::pe + 8;
    m.size = 4;
    m.kind = DiffMaskKind::Timestamp;
    m.note = "Synthetic header timestamp";
    options.masks = {m};
    const auto unchanged = [&] {
        need(std::ranges::equal(target.bytes(), bytes) && std::ranges::equal(base.bytes(), changed) &&
                 options.masks.size() == 1 && options.masks.front().note == m.note,
             "Failure changed caller-owned inputs");
    };
    const auto verify = [&](const d::LinkedImageReport& value) {
        need(value.raw_file.identical == false && value.raw_image.identical == false &&
                 value.masked_file.identical == true && value.masked_file.excluded_bytes == 4 &&
                 value.target_sha256 == target.sha256() && value.base_sha256 == base.sha256() &&
                 value.header_differences == 1 && value.headers.size() == 1 && value.decisions.size() == 1 &&
                 value.target_section_count == 3 && value.base_section_count == 3 && value.section_layout.size() == 6 &&
                 value.section_layout.front().raw_same_rva.percent == 100,
             "Fault returned an incomplete or substituted linked report");
    };
    sweep("linked compare", [&] { return d::compare_linked_images(target, base, options); }, verify, unchanged);
    const auto report = d::compare_linked_images(target, base, options);
    const auto json = d::linked_report_json(report).dump();
    const auto text = d::linked_report_text(report);
    sweep(
        "linked JSON", [&] { return d::linked_report_json(report).dump(); },
        [&](const auto& value) { need(value == json, "Fault changed JSON report"); }, unchanged);
    sweep(
        "linked text", [&] { return d::linked_report_text(report); },
        [&](const auto& value) { need(value == text, "Fault changed text report"); }, unchanged);
    const auto rule_bytes = testing::pe_rules_fixture();
    const auto rule_image = parse_pe(rule_bytes);
    d::LinkedOptions rule_options;
    rule_options.rules.enabled.fill(true);
    const auto rule_baseline = d::compare_linked_images(rule_image, rule_image, rule_options);
    const auto rule_json = d::linked_report_json(rule_baseline).dump();
    const auto rule_verify = [&](const d::LinkedImageReport& value) {
        need(d::linked_report_json(value).dump() == rule_json, "Rule fault returned partial exclusion decisions");
    };
    const auto rules_unchanged = [&] {
        need(std::ranges::equal(rule_image.bytes(), rule_bytes) && rule_options.rules.enabled.front(),
             "Rule fault changed owned inputs");
        unchanged();
    };
    sweep(
        "PE mask rules", [&] { return d::compare_linked_images(rule_image, rule_image, rule_options); }, rule_verify,
        rules_unchanged);
    const auto rule_text = d::linked_report_text(rule_baseline);
    sweep(
        "PE rules JSON", [&] { return d::linked_report_json(rule_baseline).dump(); },
        [&](const auto& value) { need(value == rule_json, "Fault changed populated PE-rule JSON"); }, rules_unchanged);
    sweep(
        "PE rules text", [&] { return d::linked_report_text(rule_baseline); },
        [&](const auto& value) { need(value == rule_text, "Fault changed populated PE-rule text"); }, rules_unchanged);
    auto invalid_rule_bytes = rule_bytes;
    testing::put32(invalid_rule_bytes, 0x514, 0x80000000);
    const auto invalid_rule_image = parse_pe(invalid_rule_bytes);
    auto unconfirmed_rules = rule_options;
    unconfirmed_rules.mask_policy.confirmation_bytes = 1;
    const auto declined = d::compare_linked_images(invalid_rule_image, rule_image, unconfirmed_rules);
    const auto declined_json = d::linked_report_json(declined).dump();
    const auto declined_unchanged = [&] {
        rules_unchanged();
        need(std::ranges::equal(invalid_rule_image.bytes(), invalid_rule_bytes) &&
                 unconfirmed_rules.mask_policy.confirmation_bytes == 1,
             "Fault changed malformed/large rule inputs");
    };
    sweep(
        "PE declined rules",
        [&] { return d::compare_linked_images(invalid_rule_image, rule_image, unconfirmed_rules); },
        [&](const auto& value) {
            need(d::linked_report_json(value).dump() == declined_json, "Fault published partial rule refusals");
        },
        declined_unchanged);
    sweep(
        "PE declined JSON", [&] { return d::linked_report_json(declined).dump(); },
        [&](const auto& value) { need(value == declined_json, "Fault changed malformed/large rule findings"); },
        declined_unchanged);
    const auto map_text = testing::synthetic_link_map();
    const auto map_image = testing::synthetic_link_map_image();
    const auto captured_map = d::parse_link_map(map_text);
    const auto bound_map = d::bind_link_map(captured_map, map_image);
    const auto verify_map = [&](const d::LinkMap& value) {
        need(value.sha256() == captured_map.sha256() && value.symbols().size() == 9 && value.groups().size() == 4,
             "MAP fault returned different facts");
    };
    const auto verify_bound = [&](const d::LinkMapEvidence& value) {
        need(value.image_sha256 == map_image.sha256() && value.map.sha256() == captured_map.sha256() &&
                 value.symbols.size() == 9 && value.groups.size() == 4 && value.reserved_symbols == 1 &&
                 value.initialized_group_bytes == 1024 && value.reserved_group_bytes == 64 &&
                 value.unmapped_symbols == 1,
             "MAP fault returned incomplete binding evidence");
    };
    const auto map_unchanged = [&] {
        unchanged();
        verify_map(captured_map);
        verify_bound(bound_map);
    };
    sweep("MAP parse", [&] { return d::parse_link_map(map_text); }, verify_map, map_unchanged);
    const auto footer_text = map_text + "\nFIXUPS: 1006\n";
    const auto footer_hash = sha256(footer_text);
    sweep(
        "MAP FIXUPS parse", [&] { return d::parse_link_map(footer_text); },
        [&](const d::LinkMap& value) {
            need(value.sha256() == footer_hash && value.symbols().size() == 9 && value.unknown_lines() == 1 &&
                     value.diagnostics().size() == 1 && value.diagnostics()[0].text == "FIXUPS: 1006",
                 "Footer fault changed MAP facts or diagnostics");
        },
        map_unchanged);
    sweep("MAP binding", [&] { return d::bind_link_map(captured_map, map_image); }, verify_bound, map_unchanged);
    const auto jump_map = d::parse_link_map(testing::synthetic_entry_jump_map());
    const auto jump_image = testing::synthetic_entry_jump_image();
    sweep(
        "MAP entry jump binding", [&] { return d::bind_link_map(jump_map, jump_image); },
        [&](const d::LinkMapEvidence& value) {
            need(value.entry_checked && value.entry_rva == 0x1010u && value.entry_jumps.size() == 1 &&
                     value.entry_jumps[0].source_rva == 0x1005u && value.entry_jumps[0].target_rva == 0x1010u,
                 "Entry jump binding changed under fault");
        },
        map_unchanged);
    const auto map_json = d::link_map_json(bound_map, 8192).dump();
    const auto map_display = d::link_map_text(bound_map, 8192);
    sweep(
        "MAP JSON", [&] { return d::link_map_json(bound_map, 8192).dump(); },
        [&](const auto& value) { need(value == map_json, "MAP fault changed JSON"); }, map_unchanged);
    sweep(
        "MAP text", [&] { return d::link_map_text(bound_map, 8192); },
        [&](const auto& value) { need(value == map_display, "MAP fault changed text"); }, map_unchanged);
    const auto map_file = root / "source.map";
    {
        std::ofstream out(map_file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(map_text.data(), static_cast<std::streamsize>(map_text.size()));
    }
    sweep(
        "MAP file capture", [&] { return d::load_link_map(map_file); }, verify_map,
        [&] {
            map_unchanged();
            const auto data = read_binary(map_file);
            need(sha256(data) == captured_map.sha256(), "MAP capture changed source file");
        });
    testing::LinkObjectsFixture linked_fixture;
    const auto linked_map = d::parse_link_map(linked_fixture.map_text);
    const auto linked_input = linked_fixture.input();
    const auto placed = d::analyze_linked_objects(linked_map, linked_fixture.image, std::span(&linked_input, 1));
    const auto verify_placed = [&](const d::LinkObjectEvidence& value) {
        need(value.consistent_sections == 3 && value.reserved_sections == 1 && value.matched_fields == 3 &&
                 value.consistent_initialized_bytes == 26 && value.objects[0].fields[2].expected == 0u,
             "Object placement fault returned incomplete evidence");
    };
    const auto linked_unchanged = [&] {
        map_unchanged();
        need(linked_input.object.sha256() == sha256(linked_fixture.coff_bytes), "Placement changed captured object");
        verify_placed(placed);
    };
    sweep(
        "object placement",
        [&] { return d::analyze_linked_objects(linked_map, linked_fixture.image, std::span(&linked_input, 1)); },
        verify_placed, linked_unchanged);
    const auto entry = d::find_definition(linked_input.object, "Entry");
    need(entry.has_value(), "Missing linked fault fixture definition");
    const auto verify_symbol = [&](const d::LinkedSymbolCapture& value) {
        need(value.payload_available && value.verified_fields == 3 && !value.unavailable_fields &&
                 value.input.bytes == linked_fixture.image.read(Rva{0x1000}, 17),
             "Linked symbol fault returned incomplete or substituted bytes");
    };
    sweep(
        "linked symbol capture", [&] { return d::read_linked_symbol(placed, linked_fixture.image, 0, *entry); },
        verify_symbol, linked_unchanged);

    const auto thunk_fixture = testing::linked_entry_thunk(true);
    const auto thunk_reader = d::capture_link_thunks(thunk_fixture.image);
    const auto proof = thunk_reader.compare(0x1040, 0x1100);
    need(proof.equivalent(), "Missing import thunk fault baseline");
    const auto proof_json = d::link_thunk_json(proof).dump();
    auto bound_thunk_bytes =
        std::vector<std::byte>(thunk_fixture.image.bytes().begin(), thunk_fixture.image.bytes().end());
    testing::put32(bound_thunk_bytes, testing::SyntheticPe::kernel_descriptor, testing::SyntheticPe::kernel_slots_rva);
    testing::put32(bound_thunk_bytes, testing::SyntheticPe::kernel_descriptor + 4, 1);
    testing::put32(bound_thunk_bytes, testing::SyntheticPe::kernel_slots + 4, 0x80000017u);
    const auto bound_thunk_image = parse_pe(bound_thunk_bytes);
    sweep(
        "bound lookup thunk capture", [&] { return d::capture_link_thunks(bound_thunk_image); },
        [&](const auto& value) {
            const auto alias = value.compare(0x1040, 0x1100);
            need(alias.equivalent() && alias.actual().imported && alias.actual().imported->name.empty() &&
                     !alias.actual().imported->ordinal &&
                     alias.actual().imported->identity_basis == d::PeImportIdentityBasis::AddressStorageAlias,
                 "Fault promoted bound lookup storage into import identity");
        },
        [&] {
            linked_unchanged();
            need(std::ranges::equal(bound_thunk_image.bytes(), bound_thunk_bytes),
                 "Bound thunk failure changed source bytes");
        });
    sweep(
        "thunk image capture", [&] { return d::capture_link_thunks(thunk_fixture.image); },
        [&](const auto& value) { need(value.compare(0x1040, 0x1100).equivalent(), "Fault lost import facts"); },
        linked_unchanged);
    sweep(
        "thunk path compare", [&] { return thunk_reader.compare(0x1040, 0x1100); },
        [&](const auto& value) { need(d::link_thunk_json(value).dump() == proof_json, "Fault changed path facts"); },
        linked_unchanged);
    sweep(
        "thunk JSON", [&] { return d::link_thunk_json(proof).dump(); },
        [&](const auto& value) { need(value == proof_json, "Fault changed thunk JSON"); }, linked_unchanged);
    const auto thunk_map = d::parse_link_map(thunk_fixture.map_text);
    const auto thunk_input = thunk_fixture.input();
    const auto thunk_placed = d::analyze_linked_objects(thunk_map, thunk_fixture.image, std::span(&thunk_input, 1));
    sweep(
        "thunk object projection",
        [&] { return d::analyze_linked_objects(thunk_map, thunk_fixture.image, std::span(&thunk_input, 1)); },
        [&](const auto& value) {
            need(value.thunk_fields == 1 && value.matched_fields == 2 && !value.mismatched_fields,
                 "Fault returned incomplete entry alias evidence");
        },
        linked_unchanged);
    sweep(
        "thunk symbol capture", [&] { return d::read_linked_symbol(thunk_placed, thunk_fixture.image, 0, *entry); },
        [&](const auto& value) {
            need(value.thunk_fields == 1 && value.verified_fields == 3 && !value.unavailable_fields &&
                     value.input.bytes == thunk_fixture.image.read(Rva{0x1000}, 17),
                 "Fault changed normalized linked bytes");
        },
        linked_unchanged);
    const auto thunk_placed_json = d::link_objects_json(thunk_placed, 8192).dump();
    sweep(
        "thunk object JSON", [&] { return d::link_objects_json(thunk_placed, 8192).dump(); },
        [&](const auto& value) { need(value == thunk_placed_json, "Fault changed embedded path report"); },
        linked_unchanged);

    auto collection_input = linked_input;
    collection_input.comparison_unit = "unit";
    const auto collection_evidence =
        d::analyze_linked_objects(linked_map, linked_fixture.image, std::span(&collection_input, 1));
    const auto collection_source = d::capture_linked_project_source(collection_evidence, linked_fixture.image);
    sweep(
        "linked project source",
        [&] { return d::capture_linked_project_source(collection_evidence, linked_fixture.image); },
        [&](const auto& value) {
            need(value.input("unit") == 0 && !value.unbound_inputs() &&
                     value.image().sha256() == linked_fixture.image.sha256(),
                 "Fault changed captured unit binding");
        },
        linked_unchanged);

    auto overlay_bytes =
        std::vector<std::byte>(linked_fixture.image.bytes().begin(), linked_fixture.image.bytes().end());
    overlay_bytes.resize(16 * 1024 * 1024);
    const auto overlay_image = parse_pe(std::move(overlay_bytes));
    const auto overlay_evidence = d::analyze_linked_objects(linked_map, overlay_image, std::span(&collection_input, 1));
    const auto overlay_source = d::capture_linked_project_source(overlay_evidence, overlay_image);
    begin_allocations();
    const auto owned_symbol = d::read_linked_symbol(overlay_evidence, overlay_image, 0, *entry);
    const auto owned_cost = end_allocations();
    begin_allocations();
    const auto borrowed_symbol = overlay_source.read_symbol(0, *entry);
    const auto borrowed_cost = end_allocations();
    need(owned_cost.requested_bytes >= 16 * 1024 * 1024 && borrowed_cost.requested_bytes < 1024 * 1024 &&
             owned_symbol.input.bytes == borrowed_symbol.input.bytes && borrowed_symbol.verified_fields == 3,
         "Retained batch reader copied executable backing per symbol or changed the result");
    std::cout << "retained symbol allocation traffic: " << borrowed_cost.requested_bytes << " bytes; mutable capture "
              << owned_cost.requested_bytes << " bytes\n";
    sweep(
        "retained linked symbol", [&] { return collection_source.read_symbol(0, *entry); },
        [&](const auto& value) {
            need(value.verified_fields == 3 && value.image_sha256 == linked_fixture.image.sha256(),
                 "Retained read fault changed verified payload");
        },
        linked_unchanged);

    const auto directory = root / "collection";
    testing::emit_link_symbol_fixture(directory);
    const auto model = load_project_read_view(directory / "project");
    const auto original = load_pe(directory / "original.exe");
    d::ProjectReportOptions collection_options;
    collection_options.linked_source = collection_source;
    const auto collection = d::project_report(model, original, collection_options);
    sweep(
        "linked project report", [&] { return d::project_report(model, original, collection_options); },
        [&](const auto& value) {
            need(value.json == collection.json && value.text == collection.text && value.totals.symbols == 4 &&
                     value.threshold_ready == collection.threshold_ready && value.totals.matched_symbols == 4,
                 "Fault returned a partial linked collection");
        },
        linked_unchanged);
    const auto mask_configuration = parse_diff_configuration(
        {{"diff/masks.csv", "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
                            "field," +
                                original.sha256() + ",unit,file,,513,4,base,unsolved,Reviewed,,false\n"}});
    const auto linked_entry = d::read_linked_symbol(collection_evidence, linked_fixture.image, 0, *entry);
    Listing original_listing(model, &original);
    const auto original_entry = d::project_symbol_input(model, original, original_listing, "entry");
    sweep(
        "linked PE mask binding",
        [&] {
            d::CompareOptions local;
            return d::bind_linked_project_masks(local, mask_configuration, original, linked_fixture.image,
                                                &original_entry, &linked_entry.input, linked_entry.rva,
                                                linked_entry.file_offset, "unit");
        },
        [&](const auto& value) {
            need(value.base.masked_bytes == 4 && value.base.spans.size() == 1 && value.base.spans[0].offset == 1 &&
                     value.base_file_offset == 0x200u,
                 "Fault changed executable mask coordinates");
        },
        linked_unchanged);

    const auto symbol_masks = parse_diff_configuration(
        {{"diff/masks.csv",
          "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\nneighbor," +
              original.sha256() + ",unit,symbol,callee,0,1,both,unsolved,Reviewed,,false\n"}});
    const auto anchors = d::capture_linked_mask_context(model, original, collection_source, 0, "unit", symbol_masks);
    const auto verify_anchors = [&](const auto& context) {
        d::CompareOptions local;
        const auto value = d::bind_linked_project_masks(
            local, symbol_masks, original, linked_fixture.image, &original_entry, &linked_entry.input, linked_entry.rva,
            linked_entry.file_offset, "unit", {}, nullptr, &context, &model);
        need(value.target.findings[0].state == d::MaskResolutionState::OutsideScope &&
                 value.base.findings[0].state == d::MaskResolutionState::OutsideScope,
             "Fault returned missing or partial neighbor anchors");
    };
    verify_anchors(anchors);
    sweep(
        "linked anchor inventory",
        [&] { return d::capture_linked_mask_context(model, original, collection_source, 0, "unit", symbol_masks); },
        verify_anchors, linked_unchanged);
    collection_options.mask_configuration = symbol_masks;
    const auto masked_collection = d::project_report(model, original, collection_options);
    sweep(
        "linked anchored collection", [&] { return d::project_report(model, original, collection_options); },
        [&](const auto& value) {
            need(value.json == masked_collection.json && value.text == masked_collection.text,
                 "Fault published a partial anchored collection");
        },
        linked_unchanged);
    auto symbol_header = m;
    symbol_header.side = DiffMaskSide::Both;
    symbol_header.id = "symbol-header";
    symbol_header.location = DiffMaskLocation::Symbol;
    symbol_header.symbol = "header-stamp";
    symbol_header.unit = "unit";
    symbol_header.offset = 0;
    const std::vector<d::LinkedSymbolMaskLocation> header_points{
        {symbol_header.id, DiffMaskSide::Target, d::MaskResolutionState::Applied,
         static_cast<std::uint32_t>(testing::SyntheticPe::pe + 8), 4},
        {symbol_header.id, DiffMaskSide::Base, d::MaskResolutionState::Applied,
         static_cast<std::uint32_t>(testing::SyntheticPe::pe + 8), 4}};
    const auto header_source = sha256("synthetic named header source");
    const auto verify_coordinates = [&](const auto& value) {
        need(value.target_sha256() == target.sha256() && value.base_sha256() == base.sha256() &&
                 value.decisions().size() == 1 && value.location(symbol_header.id, DiffMaskSide::Base),
             "Fault returned a partial whole-file coordinate input");
    };
    sweep(
        "whole-file symbol coordinates",
        [&] {
            return d::capture_linked_symbol_masks(target, base, std::span(&symbol_header, 1), header_points,
                                                  header_source);
        },
        verify_coordinates, unchanged);
    d::LinkedOptions symbolic_options;
    symbolic_options.masks = {symbol_header};
    symbolic_options.symbol_masks =
        d::capture_linked_symbol_masks(target, base, std::span(&symbol_header, 1), header_points, header_source);
    sweep(
        "whole-file symbol byte comparison", [&] { return d::compare_linked_images(target, base, symbolic_options); },
        [&](const auto& value) {
            need(value.raw_file.identical == false && value.masked_file.identical == true &&
                     value.target_masks.masked_bytes == 4 && value.base_masks.masked_bytes == 4,
                 "Fault lost named mask coordinates or changed raw identity");
        },
        unchanged);
    d::LinkedFileSymbolMaskOptions whole_options;
    whole_options.source = collection_source;
    whole_options.configuration = symbol_masks;
    const auto whole_source = d::capture_linked_file_symbol_masks(model, original, linked_fixture.image, whole_options);
    const auto whole_provenance = whole_source.provenance_json();
    sweep(
        "whole-file project mask source",
        [&] { return d::capture_linked_file_symbol_masks(model, original, linked_fixture.image, whole_options); },
        [&](const auto& value) {
            need(value.provenance_json() == whole_provenance &&
                     value.locations(model).location("neighbor", DiffMaskSide::Base) &&
                     value.locations(model).location("neighbor", DiffMaskSide::Base)->rva == 0x1100,
                 "Fault published a partial or different whole-file mask source");
        },
        linked_unchanged);
    const auto scalar = testing::linked_named_float("__real@3f800000");
    const auto scalar_input = scalar.input();
    const auto scalar_map = d::parse_link_map(scalar.map_text);
    const auto scalar_placed = d::analyze_linked_objects(scalar_map, scalar.image, std::span(&scalar_input, 1));
    const auto scalar_hash = sha256(scalar.image.read(Rva{0x3000}, 4));
    sweep(
        "linked scalar capture", [&] { return d::read_linked_symbol(scalar_placed, scalar.image, 0, *entry); },
        [&](const d::LinkedSymbolCapture& value) {
            need(value.verified_fields == 3 && value.input.references[0].target_value_hash == scalar_hash,
                 "Fault lost actual linked literal-value evidence");
        },
        linked_unchanged);
    d::LinkedSymbolComparison symbolic;
    symbolic.base = d::read_linked_symbol(placed, linked_fixture.image, 0, *entry);
    symbolic.target = symbolic.base.input;
    symbolic.target.native_symbol = "entry";
    symbolic.target.native_owner = "code";
    symbolic.target.native_unit = symbolic.unit = "unit";
    symbolic.target_rva = 0x1000;
    symbolic.pair = {*entry, d::PairingRule::Exact};
    symbolic.available = true;
    symbolic.options.mask_settings_resolved = true;
    symbolic.result = d::compare(symbolic.target, symbolic.base.input, symbolic.options);
    symbolic.ready = symbolic.result.complete && symbolic.result.extent_confirmed;
    need(symbolic.ready, "Incomplete symbolic fault baseline");
    const auto symbolic_json = d::linked_symbol_json(symbolic, false).dump();
    const auto symbolic_text = d::linked_symbol_text(symbolic, false);
    sweep(
        "linked symbol JSON", [&] { return d::linked_symbol_json(symbolic, false).dump(); },
        [&](const auto& value) { need(value == symbolic_json, "Fault changed symbolic JSON"); }, linked_unchanged);
    sweep(
        "linked symbol text", [&] { return d::linked_symbol_text(symbolic, false); },
        [&](const auto& value) { need(value == symbolic_text, "Fault changed symbolic text"); }, linked_unchanged);
    const auto placed_json = d::link_objects_json(placed, 8192).dump();
    sweep(
        "object JSON", [&] { return d::link_objects_json(placed, 8192).dump(); },
        [&](const auto& value) { need(value == placed_json, "Placement fault changed JSON"); }, linked_unchanged);
    const auto input_dir = root / "linked-inputs";
    linked_fixture.write_files(input_dir);
    const auto manifest = input_dir / "inputs.json";
    {
        std::ofstream out(manifest, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out << "{\"schema\":\"diffzilla.link-inputs\",\"schema_version\":1,\"inputs\":[{\"id\":\"unit\",\"map_object\":"
               "\"unit.obj\",\"path\":\"unit.obj\"}]}";
    }
    const auto manifest_bytes = read_binary(manifest);
    sweep(
        "link input capture",
        [&] { return d::capture_link_inputs(manifest, linked_map.sha256(), linked_fixture.image.sha256()); },
        [&](const d::CapturedLinkInputs& value) {
            need(value.inputs.size() == 1 && value.inputs[0].object.sha256() == linked_input.object.sha256() &&
                     value.manifest_sha256 == sha256(manifest_bytes),
                 "Capture fault returned wrong input");
        },
        [&] {
            linked_unchanged();
            need(read_binary(manifest) == manifest_bytes &&
                     read_binary(input_dir / "unit.obj") == linked_fixture.coff_bytes,
                 "Capture changed input files");
        });
    const auto file = root / "source.exe";
    {
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    sweep(
        "linked file capture", [&] { return d::load_linked_image(file); },
        [&](const PeImage& value) { need(std::ranges::equal(value.bytes(), bytes), "Fault changed captured PE"); },
        [&] {
            unchanged();
            need(read_binary(file) == bytes, "Capture changed source file");
        });
    const auto import_bytes = testing::pe_imports_fixture();
    const auto import_image = parse_pe(import_bytes);
    const auto import_path = root / "imports.exe";
    {
        std::ofstream out(import_path, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(import_bytes.data()),
                  static_cast<std::streamsize>(import_bytes.size()));
    }
    const d::LinkedWorkbenchPaths import_paths{import_path, {}, {}};
    const auto import_source = d::capture_linked_workbench(import_image, import_paths);
    const auto import_report = d::compare_linked_images(import_image, import_image);
    const auto import_json = d::linked_report_json(import_report, nullptr, nullptr, &import_source.imports()).dump();
    const auto import_text = d::linked_report_text(import_report, nullptr, nullptr, {}, &import_source.imports());
    const auto import_unchanged = [&] {
        need(std::ranges::equal(import_image.bytes(), import_bytes) && read_binary(import_path) == import_bytes,
             "Import fault changed caller or file bytes");
        unchanged();
    };
    sweep(
        "linked import capture", [&] { return d::capture_linked_workbench(import_image, import_paths); },
        [&](const auto& value) {
            need(d::linked_report_json(import_report, nullptr, nullptr, &value.imports()).dump() == import_json,
                 "Import fault returned missing or substituted metadata/order");
        },
        import_unchanged);
    sweep(
        "linked import JSON",
        [&] { return d::linked_report_json(import_report, nullptr, nullptr, &import_source.imports()).dump(); },
        [&](const auto& value) { need(value == import_json, "Import fault returned truncated JSON"); },
        import_unchanged);
    sweep(
        "linked import text",
        [&] { return d::linked_report_text(import_report, nullptr, nullptr, {}, &import_source.imports()); },
        [&](const auto& value) { need(value == import_text, "Import fault returned truncated text"); },
        import_unchanged);
    const auto reserved_bytes = testing::pe_reserved_iat_fixture();
    const auto reserved_image = parse_pe(reserved_bytes);
    d::PeImportEvidence reserved_imports;
    reserved_imports.target.layout = reserved_imports.base.layout = inspect_pe_imports(reserved_image);
    reserved_imports.order = d::compare_pe_imports(*reserved_imports.target.layout, *reserved_imports.base.layout);
    const auto reserved_report = d::compare_linked_images(reserved_image, reserved_image);
    const auto reserved_json = d::linked_report_json(reserved_report, nullptr, nullptr, &reserved_imports).dump();
    const auto reserved_text = d::linked_report_text(reserved_report, nullptr, nullptr, {}, &reserved_imports);
    const auto reserved_unchanged = [&] {
        need(std::ranges::equal(reserved_image.bytes(), reserved_bytes),
             "Reserved import fault changed captured bytes");
        unchanged();
    };
    sweep(
        "linked reserved import JSON",
        [&] { return d::linked_report_json(reserved_report, nullptr, nullptr, &reserved_imports).dump(); },
        [&](const auto& value) { need(value == reserved_json, "Reserved import fault returned partial JSON"); },
        reserved_unchanged);
    sweep(
        "linked reserved import text",
        [&] { return d::linked_report_text(reserved_report, nullptr, nullptr, {}, &reserved_imports); },
        [&](const auto& value) { need(value == reserved_text, "Reserved import fault returned partial text"); },
        reserved_unchanged);
    const auto bound_bytes = testing::pe_bound_imports_fixture();
    const auto bound_image = parse_pe(bound_bytes);
    d::PeImportEvidence bound_imports;
    bound_imports.target.layout = bound_imports.base.layout = inspect_pe_imports(bound_image);
    bound_imports.order = d::compare_pe_imports(*bound_imports.target.layout, *bound_imports.base.layout);
    const auto bound_report = d::compare_linked_images(bound_image, bound_image);
    const auto bound_json = d::linked_report_json(bound_report, nullptr, nullptr, &bound_imports).dump();
    const auto bound_text = d::linked_report_text(bound_report, nullptr, nullptr, {}, &bound_imports);
    const auto bound_unchanged = [&] {
        need(std::ranges::equal(bound_image.bytes(), bound_bytes), "Bound report fault changed captured bytes");
        unchanged();
    };
    sweep(
        "linked bound import JSON",
        [&] { return d::linked_report_json(bound_report, nullptr, nullptr, &bound_imports).dump(); },
        [&](const auto& value) { need(value == bound_json, "Bound report fault returned partial JSON"); },
        bound_unchanged);
    sweep(
        "linked bound import text",
        [&] { return d::linked_report_text(bound_report, nullptr, nullptr, {}, &bound_imports); },
        [&](const auto& value) { need(value == bound_text, "Bound report fault returned partial text"); },
        bound_unchanged);
    const auto work_dir = root / "workbench";
    testing::emit_link_symbol_fixture(work_dir);
    const auto work_original = load_pe(work_dir / "original.exe");
    const std::string work_manifest_text =
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
    {
        std::ofstream work_output(work_dir / "inputs.json", std::ios::binary);
        work_output.exceptions(std::ios::badbit | std::ios::failbit);
        work_output << work_manifest_text;
    }
    d::LinkedWorkbenchPaths paths{work_dir / "linked.exe", work_dir / "linked.map", work_dir / "inputs.json"};
    const auto work_source = d::capture_linked_workbench(work_original, paths);
    const auto work_raw = d::capture_linked_workbench(work_original, paths, {}, nullptr, false);
    const auto work_files = std::array{paths.image, paths.map, paths.inputs, work_dir / "unit.obj"};
    std::map<fs::path, std::vector<std::byte>> pinned;
    for (const auto& path : work_files)
        pinned.emplace(path, read_binary(path));
    const auto work_unchanged = [&] {
        unchanged();
        for (const auto& [path, value] : pinned)
            need(read_binary(path) == value, "Retained capture changed input bytes");
    };
    const auto work_imports =
        d::pe_imports_json(work_source.imports(), work_original.sha256(), work_source.image().sha256(), 0).dump();
    const auto verify_work = [&](const d::LinkedWorkbenchSource& value, bool units) {
        need(d::pe_imports_json(value.imports(), value.original().sha256(), value.image().sha256(), 0).dump() ==
                 work_imports,
             "Capture fault silently downgraded import observations");
        need(value.original().sha256() == work_original.sha256() &&
                 value.image().sha256() == work_source.image().sha256() && value.map() &&
                 value.map()->map.sha256() == work_source.map()->map.sha256() && value.objects() &&
                 value.objects()->matched_fields == 3 && value.manifest_sha256() == sha256(work_manifest_text) &&
                 bool(value.project_source()) == units,
             "Capture fault returned substituted or partial evidence");
    };
    sweep(
        "linked workbench capture", [&] { return d::capture_linked_workbench(work_original, paths); },
        [&](const auto& value) { verify_work(value, true); }, work_unchanged);
    sweep(
        "linked workbench raw capture",
        [&] { return d::capture_linked_workbench(work_original, paths, {}, nullptr, false); },
        [&](const auto& value) { verify_work(value, false); }, work_unchanged);
    const auto preserve = [&](const d::LinkedWorkbenchPaths& selected, d::LinkedWorkbenchLimits limits = {}) {
        return d::capture_linked_workbench(work_original, selected, limits, nullptr, true,
                                           d::LinkedOptionalPolicy::PreserveRaw);
    };
    sweep(
        "linked optional valid", [&] { return preserve(paths); },
        [&](const auto& value) {
            verify_work(value, true);
            need(value.map_capture().state == d::LinkedArtifactState::Captured &&
                     value.inputs_capture().state == d::LinkedArtifactState::Captured,
                 "Allocation failure became an optional valid-input refusal");
        },
        work_unchanged);
    const auto expected_raw =
        d::linked_report_json(d::compare_linked_images(work_original, work_source.image())).dump();
    const auto refused = [&](const auto& value, d::LinkedArtifactState map_state, d::LinkedArtifactState input_state) {
        need(value.original().sha256() == work_original.sha256() &&
                 value.image().sha256() == work_source.image().sha256() && value.map_capture().state == map_state &&
                 value.inputs_capture().state == input_state && !value.objects() && !value.project_source(),
             "Partial fault invented optional evidence");
        need(d::linked_report_json(d::compare_linked_images(value.original(), value.image())).dump() == expected_raw,
             "Partial fault substituted raw/header evidence");
        need((map_state != d::LinkedArtifactState::Refused || !value.map_capture().problem.empty()) &&
                 !value.inputs_capture().problem.empty(),
             "Optional refusal lost its diagnostic");
    };
    auto optional_paths = paths;
    optional_paths.map = work_dir / "absent.map";
    sweep(
        "linked optional missing MAP", [&] { return preserve(optional_paths); },
        [&](const auto& value) { refused(value, d::LinkedArtifactState::Refused, d::LinkedArtifactState::Blocked); },
        work_unchanged);
    const auto optional_write = [&](const fs::path& file, std::string_view bytes) {
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    };
    optional_paths = paths;
    optional_paths.inputs = work_dir / "malformed.json";
    optional_write(optional_paths.inputs, "{");
    sweep(
        "linked optional malformed manifest", [&] { return preserve(optional_paths); },
        [&](const auto& value) { refused(value, d::LinkedArtifactState::Captured, d::LinkedArtifactState::Refused); },
        work_unchanged);
    optional_paths.inputs = work_dir / "duplicate.json";
    const std::string duplicate_inputs =
        R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"one","unit":"unit","map_object":"unit.obj","path":"unit.obj"},{"id":"two","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
    optional_write(optional_paths.inputs, duplicate_inputs);
    sweep(
        "linked optional duplicate binding", [&] { return preserve(optional_paths); },
        [&](const auto& value) {
            refused(value, d::LinkedArtifactState::Captured, d::LinkedArtifactState::Refused);
            need(value.manifest_sha256() == sha256(duplicate_inputs), "Refusal lost known manifest identity");
        },
        work_unchanged);
    optional_paths = paths;
    optional_paths.map = work_dir / "limited.map";
    optional_write(optional_paths.map, std::string(4 * 1024 * 1024, 'x'));
    d::LinkedWorkbenchLimits partial_limits;
    partial_limits.retained_bytes = 16 * 1024 * 1024;
    sweep(
        "linked optional MAP limit", [&] { return preserve(optional_paths, partial_limits); },
        [&](const auto& value) {
            refused(value, d::LinkedArtifactState::Refused, d::LinkedArtifactState::Blocked);
            need(value.map_capture().limited && value.retained_bytes() <= partial_limits.retained_bytes,
                 "Optional limit fault lost its bound");
        },
        work_unchanged);
    const auto progress_model = load_project_read_view(work_dir / "project");
    d::ProjectReportOptions progress_options;
    progress_options.linked_source = *work_source.project_source();
    const auto expected_progress = d::project_report(progress_model, work_source.original(), progress_options);
    struct ObservedReport {
        d::ProjectReport report;
        std::vector<d::ProjectUnitUpdate> units;
    };
    sweep(
        "linked unit progress",
        [&] {
            ObservedReport result;
            auto options = progress_options;
            options.unit_update = [&](d::ProjectUnitUpdate update) { result.units.push_back(std::move(update)); };
            result.report = d::project_report(progress_model, work_source.original(), options);
            return result;
        },
        [&](const ObservedReport& value) {
            need(value.report.json == expected_progress.json && value.report.text == expected_progress.text &&
                     value.units.size() == 2,
                 "Observed report fault changed final bytes or lost unit boundaries");
            const auto& first = value.units[0];
            const auto& last = value.units[1];
            need(first.stage == d::ProjectUnitStage::Started && !first.totals && first.json.empty() &&
                     last.stage == d::ProjectUnitStage::Compared && last.totals && last.problem.empty() &&
                     last.unit_id == "unit" && last.unit_count == 1 && last.completed_units == 1 && last.row_count > 0,
                 "Observed report fault invented incomplete successful unit evidence");
            const auto document = nlohmann::json::parse(last.json);
            need(document.at("schema").get_ref<const std::string&>() == "diffzilla.project-unit-progress" &&
                     document.at("provisional").get<bool>() && !document.at("threshold_ready").get<bool>(),
                 "Observed report fault acquired final report authority");
        },
        work_unchanged);
    const auto work_entry = d::find_definition(work_source.objects()->objects[0].input.object, "Entry");
    need(work_entry.has_value(), "Workbench entry missing");
    const auto symbol_verify = [&](const d::LinkedSymbolCapture& value) {
        need(value.image_sha256 == work_source.image().sha256() && value.verified_fields == 3 &&
                 value.payload_available && value.input.size == 17,
             "Retained workbench symbol fault lost evidence");
    };
    sweep(
        "linked workbench symbol", [&] { return work_source.read_symbol(0, *work_entry); }, symbol_verify,
        work_unchanged);
    sweep(
        "linked workbench raw symbol", [&] { return work_raw.read_symbol(0, *work_entry); }, symbol_verify,
        work_unchanged);
    const auto work_model = load_project_read_view(work_dir / "project");
    const auto selected_work = [&] {
        return d::compare_selected_linked_symbol(
            work_model, work_source.original(), work_source.image(), *work_source.objects(), "actual", "entry", "unit",
            {}, work_model.diff_configuration(), {}, 64, {}, &work_source, nullptr, {}, true);
    };
    const auto expected_paths = d::linked_path_defaults(work_model, paths);
    sweep(
        "linked portable defaults", [&] { return d::linked_path_defaults(work_model, paths); },
        [&](const auto& value) {
            need(value == expected_paths, "Path allocation failure returned substituted defaults");
        },
        work_unchanged);
    const auto selected_work_json = d::linked_symbol_json(selected_work(), false).dump();
    sweep(
        "linked workbench selected", selected_work,
        [&](const auto& value) {
            need(d::linked_symbol_json(value, false).dump() == selected_work_json,
                 "Fault returned partial retained selected comparison");
        },
        work_unchanged);
    const auto types_root = root / "workbench-types";
    need(fs::create_directory(types_root), "Type fixture exists");
    testing::PdbDiffFixture type_fixture(types_root);
    const auto selections = d::capture_unit_type_servers({{"unit", type_fixture.pdb_path}});
    const auto type_source = d::capture_unit_type_snapshot(selections);
    const auto type_object = d::load_coff(type_fixture.comdat_path);
    d::UnitTypeServerCapture type_capture;
    const auto enriched = type_source.apply(type_object, "unit", 0, type_capture);
    const auto types_unchanged = [&] {
        work_unchanged();
        need(read_binary(type_fixture.pdb_path) == testing::PdbDiffFixture::pdb(),
             "Type capture modified selected PDB");
    };
    sweep(
        "retained PDB capture", [&] { return d::capture_unit_type_snapshot(selections); },
        [&](const auto& value) {
            need(value.apply(type_object, "unit", 0, type_capture).comparison_identity() ==
                     enriched.comparison_identity(),
                 "PDB capture fault substituted evidence");
        },
        types_unchanged);
    sweep(
        "retained PDB application", [&] { return type_source.apply(type_object, "unit", 0, type_capture); },
        [&](const auto& value) {
            need(value.comparison_identity() == enriched.comparison_identity(),
                 "PDB application fault returned partial types");
        },
        types_unchanged);
    // An image-sized copy on every selection defeats the retained-source contract.
    auto large_bytes = read_binary(paths.image);
    large_bytes.resize(16 * 1024 * 1024);
    const auto large_file = work_dir / "large.exe";
    {
        std::ofstream work_output(large_file, std::ios::binary);
        work_output.exceptions(std::ios::badbit | std::ios::failbit);
        work_output.write(reinterpret_cast<const char*>(large_bytes.data()),
                          static_cast<std::streamsize>(large_bytes.size()));
    }
    const auto large = d::capture_linked_workbench(work_original, {large_file, paths.map, paths.inputs});
    begin_allocations();
    const auto cheap = large.read_symbol(0, *work_entry);
    const auto cheap_stats = end_allocations();
    begin_allocations();
    const auto copied_symbol = d::read_linked_symbol(*large.objects(), large.image(), 0, *work_entry);
    const auto copied_stats = end_allocations();
    need(cheap.verified_fields == 3 && copied_symbol.verified_fields == 3 &&
             cheap_stats.requested_bytes < 1024 * 1024 && copied_stats.requested_bytes >= large_bytes.size(),
         "Retained workbench symbol copied the whole image");
    std::cout << "workbench retained allocation traffic: " << cheap_stats.requested_bytes << " bytes; mutable capture "
              << copied_stats.requested_bytes << " bytes\n";
}
} // namespace
int main()
{
    std::set_terminate(terminate_diagnostic);
    std::cout << std::unitbuf;
    try {
        const auto root =
            fs::temp_directory_path() /
            ("diffzilla-linked-fault-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        struct Cleanup {
            fs::path p;
            ~Cleanup()
            {
                std::error_code e;
                fs::remove_all(p, e);
            }
        } cleanup{root};
        fs::create_directory(root);
        run(root);
        return 0;
    } catch (const std::exception& e) {
        end_allocation_failure();
        end_allocations();
        std::cerr << "At allocation position " << position << ": " << e.what() << '\n';
        return 1;
    }
}
