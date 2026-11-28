#include "diff_link_project.hpp"
#include "diff_link_file_symbol_masks.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_report_project.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include <cstdio>
#include <cstdlib>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif
#include "json.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected linked anchor refusal");
}
DiffConfiguration masks(const PeImage& image, std::string_view unit, std::string_view symbol, unsigned offset = 0,
                        std::string_view kind = "unsolved", std::string_view patch = "")
{
    return parse_diff_configuration(
        {{"diff/masks.csv",
          "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\nmask," +
              image.sha256() + "," + std::string(unit) + ",symbol," + std::string(symbol) + "," +
              std::to_string(offset) + ",1,both," + std::string(kind) + ",Reviewed," + std::string(patch) +
              ",false\n"}});
}
const Json& definition(const Json& report, std::string_view id)
{
    for (const auto& row : report.at("symbols"))
        if (row.value("symbol_id", "") == id && row.value("count_symbol", false))
            return row;
    throw std::runtime_error("Missing definition");
}
std::size_t defined(const d::Object& object, std::string_view name)
{
    const auto index = d::find_definition(object, name);
    need(index.has_value(), "Fixture definition missing");
    return index.value();
}
void neighbors(const fs::path& root)
{
    testing::emit_link_symbol_fixture(root / "neighbors");
    const auto directory = root / "neighbors";
    const auto model = load_project_read_view(directory / "project");
    const auto original = load_pe(directory / "original.exe");
    testing::LinkObjectsFixture fixture;
    auto input = fixture.input();
    input.comparison_unit = "unit";
    const auto evidence =
        d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image, std::span(&input, 1));
    const auto source = d::capture_linked_project_source(evidence, fixture.image);
    auto cfg = masks(original, "unit", "callee");
    const auto anchors = d::capture_linked_mask_context(model, original, source, 0, "unit", cfg);
    Listing listing(model, &original);
    auto target = d::project_symbol_input(model, original, listing, "entry");
    const auto base = source.read_symbol(0, defined(input.object, "Entry"));
    d::CompareOptions options;
    auto binding = d::bind_linked_project_masks(options, cfg, original, fixture.image, &target, &base.input, base.rva,
                                                base.file_offset, "unit", {}, nullptr, &anchors, &model);
    need(binding.target.findings[0].state == d::MaskResolutionState::OutsideScope &&
             binding.base.findings[0].state == d::MaskResolutionState::OutsideScope,
         "Neighbor anchors were missing or compared in COFF coordinates");
    d::ProjectReportOptions coverage_options;
    coverage_options.linked_source = source;
    coverage_options.mask_configuration = cfg;
    const auto covered = Json::parse(d::project_report(model, original, coverage_options).json);
    const auto& coverage = covered.at("original_coverage");
    need(coverage.at("unmasked").at("matching") == 90 &&
             coverage.at("effective").at("matching") == 89 && coverage.at("effective").at("excluded") == 1 &&
             coverage.at("effective").at("differing_or_unresolved") == 0,
         "Excluding an entire matched definition degraded raw proof or invented matching bytes");
    auto foreign_evidence = evidence;
    foreign_evidence.objects[0].input.comparison_unit = "foreign-unit";
    const auto foreign_own = d::compare_selected_linked_symbol(model, original, fixture.image, foreign_evidence,
        "unit", "entry", "unit", {}, masks(original, "unit", "entry", 1), {}, 0, {});
    need(foreign_own.target_masks.masked_bytes == 1 && foreign_own.base_masks.masked_bytes == 1,
         "An explicitly selected foreign input lost its own scoped masks");
    const auto foreign_secondary = d::compare_selected_linked_symbol(model, original, fixture.image, foreign_evidence,
        "unit", "entry", "unit", {}, cfg, {}, 0, {});
    need(foreign_secondary.target_masks.findings[0].state == d::MaskResolutionState::OutsideScope &&
             foreign_secondary.base_masks.findings[0].state == d::MaskResolutionState::CoordinateUnavailable,
         "A foreign input borrowed secondary pairings from the target unit");
    auto changed_project = load_project_snapshot(directory / "project").project();
    changed_project.name = "Another retained revision";
    save_project_new(changed_project, directory / "other-revision");
    const auto other_revision = load_project_read_view(directory / "other-revision");
    refuses([&] {
        d::bind_linked_project_masks(options, cfg, original, fixture.image, &target, &base.input, base.rva,
                                     base.file_offset, "unit", {}, nullptr, &anchors, &other_revision);
    });
    const auto missing_input = d::capture_linked_mask_context(model, original, source, {}, "unit", cfg);
    const auto missing_binding = d::bind_linked_project_masks(options, cfg, original, fixture.image, &target, nullptr,
                                                              {}, {}, "unit", {}, nullptr, &missing_input, &model);
    need(missing_binding.target.findings[0].state == d::MaskResolutionState::OutsideScope &&
             missing_binding.base.findings[0].state == d::MaskResolutionState::MissingInput,
         "A missing base erased a global original anchor");
    cfg = masks(original, "unit", "member", 1);
    target.native_member = "member";
    target.native_emission = "emission";
    binding = d::bind_linked_project_masks(options, cfg, original, fixture.image, &target, &base.input, base.rva,
                                           base.file_offset, "unit");
    need(binding.target.masked_bytes == 1 && binding.base.masked_bytes == 1,
         "Own member identity was lost behind pair_id selection");
    cfg = masks(original, "unit", "emission", 1, "post-link-patch", "patch");
    binding = d::bind_linked_project_masks(options, cfg, original, fixture.image, &target, &base.input, base.rva,
                                           base.file_offset, "unit");
    need(binding.base.masked_bytes == 0 && binding.base.findings[0].state == d::MaskResolutionState::MissingPatch,
         "Unverified post-link patch became an applied exclusion");
    auto changed_options = options;
    changed_options.target_masks = {{2, 1}};
    refuses([&] {
        d::bind_linked_project_masks(changed_options, cfg, original, fixture.image, &target, &base.input, base.rva,
                                     base.file_offset, "unit", {}, nullptr, &anchors, &model);
    });
    need(changed_options.target_masks == std::vector<d::MaskSpan>{{2, 1}}, "Refused context changed options");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::capture_linked_mask_context(model, original, source, 0, "unit", cfg, nullptr,
                                             d::ProjectCaptureLimits::batch(), &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Anchor capture ignored cancellation");
    auto project = load_project_snapshot(directory / "project").project();
    project.diff_configuration =
        parse_diff_configuration({{"diff/pairs.csv", "id,unit,target,base_symbol\ncollision,unit,callee,Entry\n"}});
    save_project_new(project, directory / "conflict");
    const auto conflicted = load_project_read_view(directory / "conflict");
    cfg = masks(original, "unit", "entry", 1);
    d::ProjectReportOptions report_options;
    report_options.linked_source = source;
    report_options.mask_configuration = cfg;
    const auto report = d::project_report(conflicted, original, report_options);
    const auto parsed = Json::parse(report.json);
    const auto& row = definition(parsed, "entry");
    need(!report.threshold_ready && row.at("mask_binding").at("base").at("masked_bytes") == 0,
         "A manual pair colliding with an exact pair supplied an applied anchor");
    const auto selected = d::compare_selected_linked_symbol(conflicted, original, fixture.image, evidence, "unit",
                                                            "entry", "unit", {}, cfg, {}, 0, {});
    need(selected.base_masks.findings[0].state == d::MaskResolutionState::AmbiguousAnchor &&
             !selected.base_masks.masked_bytes,
         "Selected path ignored project pairing collisions");
    need(model.work_stats().legacy_materializations == 0, "Anchor capture flattened mapping");
}
void whole_file(const fs::path& root)
{
    const auto directory = root / "whole-file";
    testing::emit_link_symbol_fixture(directory);
    const auto model = load_project_read_view(directory / "project");
    const auto original = load_pe(directory / "original.exe");
    testing::LinkObjectsFixture fixture;
    auto input = fixture.input();
    input.comparison_unit = "unit";
    const auto evidence =
        d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image, std::span(&input, 1));
    const auto source = d::capture_linked_project_source(evidence, fixture.image);
    d::LinkedFileSymbolMaskOptions capture;
    capture.configuration = masks(original, "unit", "callee");
    capture.source = source;
    const auto saved = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    const auto& locations = saved.locations(model);
    const auto* left = locations.location("mask", DiffMaskSide::Target);
    const auto* right = locations.location("mask", DiffMaskSide::Base);
    need(left && right && left->rva == 0x1180 && right->rva == 0x1100 && left->extent == 1 && right->extent == 1,
         "Whole-file source lost independent callee locations or extents");
    auto provenance = Json::parse(saved.provenance_json());
    need(sha256(saved.provenance_json()) == locations.source_identity() && provenance.at("inputs").size() == 1 &&
             provenance.at("inputs")[0].at("object_sha256") == input.object.sha256(),
         "Whole-file source lacks reproducible input provenance");
    d::LinkedOptions opts;
    opts.masks.assign(capture.configuration.masks().begin(), capture.configuration.masks().end());
    opts.symbol_masks = locations;
    const auto report = d::compare_linked_images(original, fixture.image, opts);
    need(report.target_masks.file_spans == std::vector<d::MaskSpan>{{0x380, 1}} &&
             report.base_masks.file_spans == std::vector<d::MaskSpan>{{0x300, 1}} && report.raw_file.identical == false,
         "Symbol anchor used object offsets or normalized a raw verdict");
    capture.source.reset();
    const auto original_only = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    const auto* missing = original_only.locations(model).location("mask", DiffMaskSide::Base);
    need(missing && missing->state == d::MaskResolutionState::CoordinateUnavailable &&
             original_only.locations(model).location("mask", DiffMaskSide::Target)->rva == 0x1180,
         "Original-only symbol masks needlessly require a MAP or object");
    auto next = load_project_snapshot(directory / "project").project();
    next.name = "Changed revision";
    save_project_new(next, directory / "other");
    const auto other = load_project_read_view(directory / "other");
    refuses([&] { (void)saved.locations(other); });
    // A supplied type source is not opened for a target-only mask.
    auto files = capture.configuration.files();
    auto& csv = files.at("diff/masks.csv");
    const auto position = csv.find(",both,");
    need(position != std::string::npos, "Missing fixture side column");
    csv.replace(position, 6, ",target,");
    capture.configuration = parse_diff_configuration(files);
    capture.source = source;
    capture.type_servers = d::capture_unit_type_servers({{"unit", directory / "missing.pdb"}});
    const auto target_only = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    need(target_only.locations(model).location("mask", DiffMaskSide::Target)->rva == 0x1180 &&
             Json::parse(target_only.provenance_json()).at("units").empty(),
         "Target-only mask read an irrelevant PDB");
    capture.configuration = masks(original, "unit", "callee");
    const auto type_missing = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    need(type_missing.locations(model).location("mask", DiffMaskSide::Base)->state ==
             d::MaskResolutionState::CoordinateUnavailable,
         "Missing requested type evidence silently fell back to a raw anchor");
    capture.type_servers.reset();
    capture.configuration = masks(original, "not-a-unit", "callee");
    const auto foreign = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    need(foreign.locations(model).location("mask", DiffMaskSide::Target)->state == d::MaskResolutionState::OtherUnit,
         "Unknown mask unit became the whole image");
    capture.configuration = masks(original, "unit", "dangling-symbol");
    const auto dangling = d::capture_linked_file_symbol_masks(model, original, fixture.image, capture);
    need(dangling.locations(model).location("mask", DiffMaskSide::Target)->state == d::MaskResolutionState::MissingAnchor,
         "Dangling original symbol was misreported as a foreign scope");
    capture.configuration = masks(original, "unit", "entry", 1);
    auto conflict = next;
    conflict.name = "Pairing conflict";
    conflict.diff_configuration =
        parse_diff_configuration({{"diff/pairs.csv", "id,unit,target,base_symbol\ncollision,unit,callee,Entry\n"}});
    save_project_new(conflict, directory / "conflict");
    const auto conflict_view = load_project_read_view(directory / "conflict");
    const auto ambiguous = d::capture_linked_file_symbol_masks(conflict_view, original, fixture.image, capture);
    need(ambiguous.locations(conflict_view).location("mask", DiffMaskSide::Base)->state ==
             d::MaskResolutionState::AmbiguousAnchor,
         "Whole-file anchor ignored competing required definitions");
    auto public_capture = capture;
    auto public_original = original;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        public_capture.source.reset();
        public_original = fixture.image;
    };
    const auto sealed =
        d::capture_linked_file_symbol_masks(model, public_original, fixture.image, public_capture, &control);
    need(sealed.locations(model).target_sha256() == original.sha256(),
         "Whole-file capture borrowed public state across callbacks");
    need(model.work_stats().legacy_materializations == 0, "Whole-file source flattened the retained revision");
}
void views(const fs::path& root, bool bss)
{
    const auto original = testing::diff_data_view_image(bss);
    auto project = testing::diff_data_view_project(original, bss);
    auto payload = bss ? std::vector<std::byte>{} : original.read(Rva{0x2100}, 32);
    if (!bss)
        testing::put32(payload, 8, 0);
    std::vector<diffzilla::Symbol> symbols;
    for (const auto& symbol : project.symbols)
        symbols.push_back({symbol.id,
                           symbol.name,
                           symbol.binding,
                           SymbolKind::Data,
                           DefinedSymbol{"allocation", symbol.rva->value - (bss ? 0x3000u : 0x2100u)},
                           {}});
    std::vector<diffzilla::Relocation> fields;
    if (!bss)
        fields.push_back({"inside", "allocation", 8, RelocationKind::Dir32, "owner", 0});
    Section section{"allocation",
                    bss ? ".bss" : ".rdata",
                    Rva{bss ? 0x3000u : 0x2100u},
                    4,
                    bss ? SectionKind::Bss : SectionKind::ReadOnlyData,
                    bss ? decltype(Section::storage){UninitializedData{32}}
                        : decltype(Section::storage){InitializedData{payload}}};
    const auto object = d::parse_coff(emit_coff(ExportPlan({section}, symbols, fields)).bytes);
    auto bytes = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    const auto start = bss ? 0x3080u : 0x2180u;
    if (!bss) {
        const auto full = original.read(Rva{0x2100}, 32);
        std::copy(full.begin(), full.end(), bytes.begin() + testing::SyntheticPe::at(start));
        testing::put32(bytes, testing::SyntheticPe::at(start + 8), 0x400000 + start);
    }
    const auto linked = parse_pe(bytes);
    std::string text =
        "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n Start Length Name Class\n";
    text += bss ? " 0003:00000000 00000200H .bss DATA\n" : " 0002:00000000 00000400H .rdata DATA\n";
    text += " Address Publics by Value Rva+Base Lib:Object\n";
    for (const auto& symbol : project.symbols) {
        char point[256];
        const auto offset = symbol.rva->value - (bss ? 0x3000u : 0x2100u);
        std::snprintf(point, sizeof(point), " %04x:%08x %s %08x view.obj\n", bss ? 3 : 2, (start & 0xfff) + offset,
                      symbol.name.c_str(), 0x400000 + start + offset);
        text += point;
    }
    text += " entry point at 0001:00000000\n Static symbols\n";
    d::LinkObjectInput input{"captured", "view.obj", object, {}, {}, "owner-module"};
    const auto evidence = d::analyze_linked_objects(d::parse_link_map(text), linked, std::span(&input, 1));
    const auto source = d::capture_linked_project_source(evidence, linked);
    const auto directory = root / (bss ? "bss-views" : "data-views");
    save_project_new(project, directory);
    const auto model = load_project_read_view(directory);
    const auto cfg = masks(original, "owner-module", "same", 4);
    auto public_source = source;
    auto public_original = original;
    auto public_cfg = cfg;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        public_original = linked;
        public_cfg = DiffConfiguration{};
    };
    const auto anchors =
        d::capture_linked_mask_context(model, public_original, public_source, 0, "owner-module", public_cfg, nullptr,
                                       d::ProjectCaptureLimits::batch(), &control);
    Listing listing(model, &original);
    const auto target = d::project_symbol_input(model, original, listing, "view");
    const auto base = source.read_symbol(0, defined(object, "_view"));
    need(base.payload_available && base.rva == start + 4, "View fixture lacks actual moved payload");
    d::CompareOptions options;
    const auto bound = d::bind_linked_project_masks(options, cfg, original, linked, &target, &base.input, base.rva,
                                                    base.file_offset, "owner-module", {}, nullptr, &anchors, &model);
    if (bss)
        need(!bound.target.masked_bytes && !bound.base.masked_bytes &&
                 bound.base.findings[0].state == d::MaskResolutionState::MissingBacking,
             "BSS anchor synthesized bytes");
    else
        need(bound.target.masked_bytes == 1 && bound.base.masked_bytes == 1 && bound.base.spans[0].offset == 0 &&
                 !bound.target.findings[0].anchor_extent_known && !bound.base.findings[0].anchor_extent_known,
             "Cross-view masks lost independent moved coordinates or invented an alias extent");
    const auto disabled =
        d::bind_linked_project_masks(options, cfg, original, linked, &target, &base.input, base.rva, base.file_offset,
                                     "owner-module", false, nullptr, &anchors, &model);
    need(disabled.base.findings[0].state == d::MaskResolutionState::Disabled, "Disabled anchors were applied");
    const auto limited =
        d::capture_linked_mask_context(model, original, source, 0, "owner-module", cfg, nullptr, {0, 0});
    const auto unavailable =
        d::bind_linked_project_masks(options, cfg, original, linked, &target, &base.input, base.rva, base.file_offset,
                                     "owner-module", {}, nullptr, &limited, &model);
    if (!bss)
        need(unavailable.base.findings[0].state == d::MaskResolutionState::CoordinateUnavailable,
             "A partial pairing inventory silently published a secondary anchor");
    d::ProjectReportOptions opts;
    opts.unit = "owner-module";
    opts.linked_source = source;
    opts.mask_configuration = cfg;
    const auto report = d::project_report(model, original, opts);
    const auto row = definition(Json::parse(report.json), "view");
    need(row.at("mask_binding").at("base").at("masked_bytes") == (bss ? 0 : 1),
         "Report did not use cross-view anchors");
}
void folds(const fs::path& root)
{
    const auto directory = root / "folds";
    need(fs::create_directory(directory), "Cannot create folded fixture directory");
    testing::DiffEmissionFixture fixture(directory);
    const auto model = load_project_read_view(fixture.root);
    const auto original = load_pe(fixture.physical.image_path);
    const auto body = original.read(Rva{0x1000}, 6);
    auto bytes = std::vector<std::byte>(original.bytes().begin(), original.bytes().end());
    const auto moved_offset = original.file_offset(Rva{0x1040}, body.size());
    const auto probe_offset = original.file_offset(Rva{0x1080}, 1);
    need(moved_offset.has_value() && probe_offset.has_value(), "Folded fixture lacks code backing");
    std::copy(body.begin(), body.end(), bytes.begin() + moved_offset.value());
    bytes[probe_offset.value()] = std::byte{0xc3};
    const auto linked = parse_pe(bytes);
    const auto object = d::parse_coff(
        emit_coff(
            ExportPlan(
                {{"a", ".text$a", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}},
                 {"b", ".text$b", Rva{0x1040}, 1, SectionKind::Code, InitializedData{body}},
                 {"probe", ".text$p", Rva{0x1080}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
                {{"a", "_A", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"a", 0}, 6},
                 {"b", "_B", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"b", 0}, 6},
                 {"probe", "_Probe", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"probe", 0}, 1}},
                {}))
            .bytes);
    const auto map = d::parse_link_map(
        "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
        " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n Address Publics by Value Rva+Base Lib:Object\n"
        " 0001:00000000 _A 00401000 f other.obj\n 0001:00000040 _B 00401040 f other.obj\n"
        " 0001:00000080 _Probe 00401080 f other.obj\n entry point at 0001:00000000\n Static symbols\n");
    d::LinkObjectInput input{"captured", "other.obj", object, {}, {}, "unit-b"};
    const auto evidence = d::analyze_linked_objects(map, linked, std::span(&input, 1));
    const auto source = d::capture_linked_project_source(evidence, linked);
    const auto ids = d::project_definition_selectors(model, resolve_comparison_unit(model, "unit-b"), nullptr, false);
    need(ids == std::vector<StableId>{"copy-a-other", "copy-b"}, "Folded selection included the physical body");
    const auto cfg = masks(original, "unit-b", "copy-a-other");
    const auto context = d::capture_linked_mask_context(model, original, source, 0, "unit-b", cfg);
    Listing listing(model, &original);
    const auto target = d::project_symbol_input(model, original, listing, "copy-b");
    const auto base = source.read_symbol(0, defined(object, "_B"));
    d::CompareOptions options;
    const auto bound = d::bind_linked_project_masks(options, cfg, original, linked, &target, &base.input, base.rva,
                                                    base.file_offset, "unit-b", {}, nullptr, &context, &model);
    need(bound.target.masked_bytes == 1 && bound.base.findings[0].state == d::MaskResolutionState::OutsideScope,
         "One original folded body collapsed distinct linked occurrences");
    const auto canonical_cfg = masks(original, "unit-b", "entry");
    const auto canonical = d::capture_linked_mask_context(model, original, source, 0, "unit-b", canonical_cfg);
    const auto probe = source.read_symbol(0, defined(object, "_Probe"));
    const auto ambiguous =
        d::bind_linked_project_masks(options, canonical_cfg, original, linked, nullptr, &probe.input, probe.rva,
                                     probe.file_offset, "unit-b", {}, nullptr, &canonical, &model);
    need(ambiguous.base.findings[0].state == d::MaskResolutionState::AmbiguousAnchor,
         "Canonical folded ID chose an arbitrary linked occurrence");
    const auto own =
        d::bind_linked_project_masks(options, canonical_cfg, original, linked, &target, &base.input, base.rva,
                                     base.file_offset, "unit-b", {}, nullptr, &canonical, &model);
    need(own.base.masked_bytes == 1, "An explicit current occurrence lost its own scoped canonical anchor");
    d::LinkedFileSymbolMaskOptions whole_options;
    whole_options.source = source;
    whole_options.configuration = masks(original, "", "entry");
    const auto whole_ambiguous = d::capture_linked_file_symbol_masks(model, original, linked, whole_options);
    need(whole_ambiguous.locations(model).location("mask", DiffMaskSide::Base)->state ==
             d::MaskResolutionState::AmbiguousAnchor,
         "Whole-file canonical fold chose one physical occurrence");
    whole_options.configuration = masks(original, "unit-b", "copy-b");
    const auto whole_emission = d::capture_linked_file_symbol_masks(model, original, linked, whole_options);
    need(whole_emission.locations(model).location("mask", DiffMaskSide::Base)->rva == 0x1040 &&
             whole_emission.locations(model).location("mask", DiffMaskSide::Target)->rva == 0x1000,
         "Emission-qualified whole-file mask lost its original or linked location");
    const auto foreign_cfg = masks(original, "unit-b", "copy-a");
    const auto foreign = d::capture_linked_mask_context(model, original, source, 0, "unit-b", foreign_cfg);
    const auto outside =
        d::bind_linked_project_masks(options, foreign_cfg, original, linked, &target, &base.input, base.rva,
                                     base.file_offset, "unit-b", {}, nullptr, &foreign, &model);
    need(outside.target.findings[0].state == d::MaskResolutionState::OutsideScope &&
             outside.base.findings[0].state == d::MaskResolutionState::MissingAnchor,
         "An emission in another unit became a local linked anchor");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"neighbors", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); neighbors(root); }},
        {"whole_file", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); whole_file(root); }},
        {"views", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); views(root, false); }},
        {"views_2", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); views(root, true); }},
        {"folds", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); folds(root); }},
    });
}
