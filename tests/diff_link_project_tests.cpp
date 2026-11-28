#include "diff_link_project.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_linked_todo.hpp"
#include "diff_report_project.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_pdb_fixture.hpp"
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
template <class F> void refuses(F work)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        work();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected linked project refusal");
}
d::LinkedProjectSource source(const testing::LinkObjectsFixture& fixture, bool bound = true)
{
    auto input = fixture.input();
    if (bound)
        input.comparison_unit = "unit";
    const auto evidence =
        d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image, std::span(&input, 1));
    return d::capture_linked_project_source(evidence, fixture.image);
}
const Json& definition(const Json& report, const char* id)
{
    for (const auto& value : report.at("symbols"))
        if (value.value("symbol_id", "") == id && value.value("count_symbol", false))
            return value;
    throw std::runtime_error("Missing linked aggregate definition");
}
void unit_progress(const fs::path& root)
{
    testing::emit_link_symbol_fixture(root);
    auto project = load_project(root / "project");
    project.modules.push_back({"z-later", "Later unit", "later.obj", "modules/later.toml"});
    const auto owner = std::ranges::find_if(project.contributions, [](const auto& c) { return c.id == "bss-owner"; });
    need(owner != project.contributions.end(), "Missing BSS fixture owner");
    owner->module_id = "z-later";
    save_project_new(project, root / "two-project");
    const auto model = load_project_read_view(root / "two-project");
    const auto image = load_pe(root / "original.exe");
    const testing::LinkObjectsFixture fixture;
    d::ProjectReportOptions options;
    options.linked_source = source(fixture);
    const auto baseline = d::project_report(model, image, options);
    auto caller_model = model;
    auto caller_image = image;
    std::vector<d::ProjectUnitUpdate> packets;
    options.unit_update = [&](d::ProjectUnitUpdate update) {
        caller_model = {};
        caller_image = fixture.image;
        packets.push_back(std::move(update));
    };
    const auto streamed = d::project_report(caller_model, caller_image, options);
    need(streamed.json == baseline.json && streamed.text == baseline.text,
         "Unit observations changed final report bytes");
    need(packets.size() == 4, "Missing started/compared observations");
    const auto final = Json::parse(baseline.json);
    for (std::size_t n = 0; n < packets.size(); ++n) {
        const auto& packet = packets[n];
        const auto index = n / 2;
        need(packet.unit_index == index && packet.unit_count == 2 && packet.unit_id == (index ? "z-later" : "unit"),
             "Unit observation changed ordering or identity");
        if (n % 2 == 0) {
            need(packet.stage == d::ProjectUnitStage::Started && !packet.totals && packet.json.empty() &&
                     packet.completed_units == index,
                 "Started packet invented completed credit");
            continue;
        }
        need(packet.stage == d::ProjectUnitStage::Compared && packet.totals && packet.completed_units == index + 1 &&
                 packet.problem.empty(),
             "Compared packet is incomplete");
        const auto document = Json::parse(packet.json);
        need(document.at("schema").get_ref<const std::string&>() == "diffzilla.project-unit-progress" &&
                 document.at("schema_version") == 1 && document.at("provisional") == true &&
                 document.at("threshold_ready") == false && document.at("unit_id") == packet.unit_id &&
                 document.at("row_count") == packet.row_count && document.at("units").size() == 1 &&
                 document.at("units").front() == final.at("units").at(index),
             "Progress was mislabeled as a final report or changed local summary");
        Json expected = Json::array();
        for (const auto& row : final.at("symbols"))
            if (row.at("unit_id") == packet.unit_id)
                expected.push_back(row);
        auto provisional_rows = document.at("symbols");
        for (auto* records : {&expected, &provisional_rows})
            for (auto& record : *records)
                if (record.contains("linked_layout")) {
                    const auto& order = record.at("linked_layout").at("relative_order");
                    need(order.at("scope") == (records == &expected ? "selected-paired-inventory" : "unit-provisional"),
                         "Layout order lost its final/provisional scope");
                    record["linked_layout"].erase("relative_order");
                }
        need(provisional_rows == expected && document.at("image").at("sha256") == image.sha256() &&
                 document.at("linked_inputs").at("image_sha256") == fixture.image.sha256(),
             "Unit progress lost owned rows or image context");
    }
    need(!caller_model.valid(), "Ownership control did not replace the public mapping");
    options.unit_update = [&](d::ProjectUnitUpdate update) {
        if (update.stage == d::ProjectUnitStage::Compared)
            need(update.json.empty() && !update.problem.empty() && update.totals.has_value(),
                 "Presentation limit silently dropped observations or invented an empty successful unit");
    };
    options.update_bytes = 1;
    const auto limited = d::project_report(model, image, options);
    need(limited.json == baseline.json && limited.text == baseline.text, "Presentation limit changed final analysis");
    options.update_bytes = packets[1].json.size() - 1;
    bool released = false;
    options.unit_update = [&](d::ProjectUnitUpdate update) {
        if (update.stage == d::ProjectUnitStage::Compared && update.unit_index == 0) {
            need(update.json.empty() && !update.problem.empty() && update.json.capacity() == std::string{}.capacity(),
                 "Oversized update retained its discarded JSON allocation");
            released = true;
        }
    };
    need(d::project_report(model, image, options).json == baseline.json && released,
         "Late presentation refusal changed final analysis");
    options.update_bytes = 0;
    refuses([&] { (void)d::project_report(model, image, options); });
    options.unit_update = {};
    need(d::project_report(model, image, options).json == baseline.json,
         "Disabled observer changed report compatibility");
    options.update_bytes = 8 * 1024 * 1024;
    for (const auto stage : {d::ProjectUnitStage::Started, d::ProjectUnitStage::Compared}) {
        bool observed = false, threw = false;
        options.unit_update = [&](d::ProjectUnitUpdate update) {
            if (update.stage == stage) {
                observed = true;
                throw ValidationError("unit-observer-sentinel");
            }
        };
        try {
            (void)d::project_report(model, image, options);
        } catch (const ValidationError& error) {
            threw = std::string_view(error.what()) == "unit-observer-sentinel";
        }
        need(observed && threw, "Observer failure became an ordinary unit diagnostic");
    }
    std::stop_source stop;
    NativeTaskControl control{stop.get_token()};
    std::size_t completed = 0;
    options.unit_update = [&](d::ProjectUnitUpdate update) {
        if (update.stage == d::ProjectUnitStage::Compared) {
            ++completed;
            stop.request_stop();
        }
    };
    bool cancelled = false;
    try {
        (void)d::project_report(model, image, options, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled && completed == 1, "Unit observer cancellation reached final publication");
    DiffMask mask;
    mask.id = "progress-mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.size = 1;
    mask.note = "Synthetic original symbol byte";
    options = {};
    options.linked_source = source(fixture);
    options.mask_configuration = with_diff_mask({}, mask);
    const auto masked = d::project_report(model, image, options);
    std::size_t compared = 0;
    options.unit_update = [&](d::ProjectUnitUpdate update) {
        if (update.stage == d::ProjectUnitStage::Compared)
            ++compared;
    };
    const auto masked_stream = d::project_report(model, image, options);
    need(compared == 2 && masked.json == masked_stream.json && masked.text == masked_stream.text,
         "Early record materialization changed mask/final summaries");
    need(model.work_stats().legacy_materializations == 0, "Unit observations flattened the retained mapping");
}
void run(const fs::path& root)
{
    testing::LinkObjectsFixture fixture;
    auto input = fixture.input();
    input.comparison_unit = "unit";
    auto evidence = d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image, std::span(&input, 1));
    const auto frame = d::capture_linked_project_source(evidence, fixture.image);
    need(frame.input("unit") == 0 && !frame.unbound_inputs() && !frame.input("Unit"),
         "Unit binding was inferred or case folded");
    need(!source(fixture, false).input("unit") && source(fixture, false).unbound_inputs() == 1,
         "Input ID implied project ownership");
    auto duplicate = evidence;
    duplicate.objects.push_back(duplicate.objects.front());
    duplicate.objects.back().input.id = "other";
    refuses([&] { (void)d::capture_linked_project_source(duplicate, fixture.image); });
    refuses([&] { (void)d::capture_linked_project_source(evidence, fixture.image, 1); });
    auto public_image = fixture.image;
    auto public_evidence = evidence;
    NativeTaskControl control;
    control.progress = [&](const auto&) {
        public_evidence.objects.clear();
        public_image = parse_pe(testing::SyntheticPe{}.build());
    };
    const auto sealed =
        d::capture_linked_project_source(public_evidence, public_image, 1024ull * 1024 * 1024, &control);
    need(sealed.image().sha256() == fixture.image.sha256() && sealed.evidence().objects.size() == 1,
         "Callback changed sealed inputs");
    auto copied = sealed;
    auto moved = std::move(copied);
    need(copied.image().sha256() == moved.image().sha256(), "Move invalidated source handle");
    const auto entry = d::find_definition(input.object, "Entry");
    need(entry.has_value(), "Fixture Entry missing");
    auto wrong_bytes = fixture.coff_bytes;
    wrong_bytes[input.object.sections()[0].raw_offset] ^= std::byte{1};
    const auto wrong_object = d::parse_coff(wrong_bytes);
    auto live_source = frame;
    auto other_fixture = fixture;
    other_fixture.image = parse_pe(testing::SyntheticPe{}.build());
    control.progress = [&](const auto&) { live_source = source(other_fixture, false); };
    const auto retained = live_source.read_symbol(0, *entry, nullptr, &control);
    need(retained.image_sha256 == fixture.image.sha256() && retained.verified_fields == 3,
         "Callback retired the immutable source while a retained symbol read was active");
    auto altered_expression = evidence;
    need(!altered_expression.objects[0].fields.empty() &&
             altered_expression.objects[0].fields[0].target_value.has_value(),
         "Missing field target in expression fixture");
    ++*altered_expression.objects[0].fields[0].target_value;
    const auto rejected_expression = d::read_linked_symbol(altered_expression, fixture.image, 0, *entry);
    need(rejected_expression.unavailable_fields == 1 && rejected_expression.verified_fields == 2,
         "Equal raw words bypassed the declared relocation expression");
    refuses([&] { (void)d::read_linked_symbol(evidence, fixture.image, 0, *entry, {}, nullptr, &wrong_object); });
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::capture_linked_project_source(evidence, fixture.image, 1024ull * 1024 * 1024, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Source capture ignored cancellation");

    const auto directory = root / "mapping";
    testing::emit_link_symbol_fixture(directory);
    const auto model = load_project_read_view(directory / "project");
    const auto original = load_pe(directory / "original.exe");
    d::ProjectReportOptions options;
    options.linked_source = frame;
    options.row_limit = 64;
    const auto first = d::project_report(model, original, options);
    const auto report = Json::parse(first.json);
    // The linked data sizes come from the object, which records none. They equal the mapped sizes and every
    // byte matches, so they are confirmed (the size is never taken from the original).
    need(report.at("mode") == "linked" && first.totals.symbols == 4 && first.threshold_ready &&
             first.totals.matched_symbols == 4,
         "Linked data that matches its mapped size byte for byte stayed unconfirmed");
    need(definition(report, "entry").at("verified_fields") == 3 &&
             definition(report, "entry").at("base_rva") == 0x1000 &&
             definition(report, "callee").at("base_rva") == 0x1100 &&
             definition(report, "callee").at("rva_delta") == -0x80,
         "Linked fields or moved symbol layout lost");
    const auto& layout = report.at("linked_layout");
    const auto& callee_layout = definition(report, "callee").at("linked_layout");
    need(layout.at("compared_order_rows") == 4 && layout.at("moved_rows") == 3 &&
             layout.at("inverted_rows") == 0 && layout.at("affects_scores") == false &&
             callee_layout.at("target").at("rva") == 0x1180 &&
             callee_layout.at("base").at("rva") == 0x1100 && callee_layout.at("rva_delta") == -0x80 &&
             callee_layout.at("declared_size_delta") == 0 && callee_layout.at("size_equal") == true,
         "Native layout lost independent PE starts or changed score semantics");
    need(!definition(report, "data").at("linked_layout").at("size_equal").is_boolean(),
         "Inferred data allocation became an established extent");
    const auto& coverage = report.at("original_coverage").at("unmasked");
    need(coverage.at("matching") == 90 && coverage.at("differing_or_unresolved") == 0 &&
             coverage.at("unmapped") == 2342,
         "Coverage lost unknown data or unmapped section bytes");
    need(model.work_stats().legacy_materializations == 0, "Linked report flattened the mapping");
    // Ignoring data leaves two complete mapped code definitions; it does not
    // erase their original data allocations from the coverage inventory.
    fs::create_directory(directory / "project/diff");
    {
        std::ofstream file(directory / "project/diff/ignored.csv", std::ios::binary);
        file << "id,unit,target,note\ndata,unit,data,Reviewed\nbss,unit,bss,Reviewed\n";
    }
    const auto code_model = load_project_read_view(directory / "project");
    auto code = d::project_report(code_model, original, options);
    auto code_json = Json::parse(code.json);
    need(code.threshold_ready && code.totals.strict_percent == 100 && code.totals.symbols == 2 &&
             code_json.at("original_coverage").at("unmasked").at("mapped_not_compared") == 72,
         "Ignored scopes either blocked mapped code or vanished from original inventory");
    options.linked_source = source(fixture, false);
    const auto missing = d::project_report(code_model, original, options);
    need(!missing.threshold_ready && !missing.totals.analysis_complete, "Unbound input silently became this unit");
    need(missing.json.find("The linked inputs assign no .obj file or object in a library to this object") != std::string::npos,
         "The unbound object's diagnostic does not say an object in a library");
    auto wrong_binding = evidence;
    wrong_binding.objects[0].input.comparison_unit = "unknown-unit";
    options.linked_source = d::capture_linked_project_source(wrong_binding, fixture.image);
    refuses([&] { (void)d::project_report(code_model, original, options); });
    auto changed = fixture;
    auto bytes = std::vector<std::byte>(changed.image.bytes().begin(), changed.image.bytes().end());
    bytes[0x201] ^= std::byte{1};
    changed.image = parse_pe(std::move(bytes));
    options.linked_source = source(changed);
    const auto bad = d::project_report(code_model, original, options);
    const auto bad_json = Json::parse(bad.json);
    need(!bad.threshold_ready && definition(bad_json, "entry").at("unavailable_fields") == 1 &&
             definition(bad_json, "entry").at("state") == "incomplete",
         "Stale COFF target hid a wrong linked field");
    // A zero-addend thunk is handled identically in selected and aggregate paths.
    options.linked_source = source(testing::linked_entry_thunk());
    const auto redirected = d::project_report(code_model, original, options);
    need(redirected.threshold_ready && definition(Json::parse(redirected.json), "entry").at("thunk_fields") == 1,
         "Aggregate lost verified entry redirects");
}
void shared_tail(const fs::path& root)
{
    testing::LinkObjectsFixture fixture;
    auto bytes = std::vector<std::byte>(fixture.image.bytes().begin(), fixture.image.bytes().end());
    std::copy_n(bytes.begin() + 0x800, 4, bytes.begin() + 0x900);
    std::copy_n(bytes.begin() + 0x800, 4, bytes.begin() + 0x910);
    const auto original = parse_pe(bytes);
    auto project = create_project(original, "Shared linked data tail", "original.exe");
    const auto data =
        std::ranges::find_if(project.sections, [](const auto& section) { return section.start.value == 0x3000; });
    need(data != project.sections.end(), "Missing data section");
    project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    project.contributions = {{"owner-a", "a", data->id, Rva{0x3100}, 4, SectionKind::Data, 1},
                             {"owner-b", "b", data->id, Rva{0x3110}, 4, SectionKind::Data, 1}};
    project.symbols = {{"a-value", "DataA", {}, "owner-a", Rva{0x3100}, SymbolBinding::External, SymbolKind::Data, 4},
                       {"b-value", "DataB", {}, "owner-b", Rva{0x3110}, SymbolBinding::External, SymbolKind::Data, 4}};
    project.diff_configuration = parse_diff_configuration(
        {{"diff/pairs.csv", "id,unit,target,base_symbol\na,a,a-value,Data\nb,b,b-value,Data\n"}});
    save_project_new(project, root / "shared-project");
    const auto model = load_project_read_view(root / "shared-project");
    const auto object = d::parse_coff(
        emit_coff(
            ExportPlan({{"data", ".data", Rva{0x3000}, 1, SectionKind::Data,
                         InitializedData{fixture.image.read(Rva{0x3000}, 8)}}},
                       {{"data", "Data", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}}, {}))
            .bytes);
    const auto map = d::parse_link_map(
        "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
        " Start Length Name Class\n 0003:00000000 00000008H .data DATA\n Address Publics by Value Rva+Base Lib:Object\n"
        " 0003:00000000 Data 00403000 a.obj\n 0003:00000000 Data 00403000 b.obj\n entry point at 0001:00000000\n "
        "Static symbols\n");
    std::vector<d::LinkObjectInput> inputs{{"first", "a.obj", object, {}, {}, "a"},
                                           {"second", "b.obj", object, {}, {}, "b"}};
    const auto evidence = d::analyze_linked_objects(map, fixture.image, inputs);
    d::ProjectReportOptions options;
    options.linked_source = d::capture_linked_project_source(evidence, fixture.image);
    const auto report = d::project_report(model, original, options);
    need(report.totals.data.target_bytes == 8 && report.totals.data.base_only_bytes == 4 &&
             report.totals.denominator == 12,
         "Shared physical linked data tail was counted twice or used original coordinates");
    const auto masks = "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
                       "tail," +
                       original.sha256() + ",,file,,2052,4,base,unsolved,Reviewed shared tail,,false\n";
    options.mask_configuration = parse_diff_configuration({{"diff/masks.csv", masks}});
    const auto masked = d::project_report(model, original, options);
    need(masked.effective_totals && masked.effective_totals->denominator == 8 &&
             Json::parse(masked.json).at("mask_coverage").at("base_only_excluded_bytes") == 4 &&
             !masked.threshold_ready,
         "PE tail mask duplicated bytes or confirmed inferred extents");
}
} // namespace

void no_effect_instructions(const fs::path& root)
{
    testing::SyntheticPe layout;
    layout.imports = false;
    layout.declare_table = false;
    auto raw = layout.build();
    const std::vector<std::byte> body{std::byte{0xc3}, std::byte{0x8b}, std::byte{0xc0},
                                      std::byte{0x90}, std::byte{0x90}, std::byte{0xcc}};
    std::copy(body.begin(), body.end(), raw.begin() + 0x200);
    const auto image = parse_pe(std::move(raw));
    auto project = create_project(image, "No-effect instructions are not declared padding", "original.exe");
    const auto code =
        std::ranges::find_if(project.sections, [](const auto& section) { return section.start.value == 0x1000; });
    need(code != project.sections.end(), "Missing code section in filler control");
    project.modules = {{"unit", "Unit", "function.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", code->id, Rva{0x1000}, 1, SectionKind::Code, 1}};
    project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 1}};
    save_project_new(project, root / "no-effect-project");
    const auto model = load_project_read_view(root / "no-effect-project");
    auto object_bytes =
        emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
                             {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                               DefinedSymbol{"code", 0}, body.size()}},
                             {}))
            .bytes;
    const auto plain = d::parse_coff(object_bytes);
    const auto section_symbol =
        std::ranges::find_if(plain.symbols(), [](const auto& symbol) { return symbol.section_symbol; });
    need(section_symbol != plain.symbols().end(), "Missing generated COMDAT section symbol");
    std::uint32_t table = 0;
    for (unsigned n = 0; n != 4; ++n)
        table |= std::to_integer<std::uint32_t>(object_bytes[8 + n]) << (8 * n);
    // Reader-only synthetic COMDAT evidence: the ordinary writer itself still
    // refuses to invent native selection claims.
    object_bytes[20 + 36 + 1] |= std::byte{0x10};
    object_bytes[table + section_symbol->raw_index * 18 + 18 + 14] = std::byte{2};
    const auto object = d::parse_coff(object_bytes);
    const auto map = d::parse_link_map(
        "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
        " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n Address Publics by Value Rva+Base Lib:Object\n"
        " 0001:00000000 Entry 00401000 f function.obj\n entry point at 0001:00000000\n Static symbols\n");
    const d::LinkObjectInput input{"function", "function.obj", object, {}, {}, "unit"};
    const auto evidence = d::analyze_linked_objects(map, image, std::span(&input, 1));
    const auto source = d::capture_linked_project_source(evidence, image);
    const auto index = d::find_definition(object, "Entry");
    need(index.has_value(), "Missing no-effect function definition");
    need(!source.read_symbol(0, *index).input.unreachable_filler.empty(),
         "Filler control did not capture bounded observations");
    for (const auto policy : {d::PaddingPolicy::Ignore, d::PaddingPolicy::Report, d::PaddingPolicy::Objdiff}) {
        d::ProjectReportOptions options;
        options.linked_source = source;
        options.padding = policy;
        const auto result = d::project_report(model, image, options);
        need(result.totals.strict_percent && *result.totals.strict_percent < 100 && !result.totals.matched_symbols &&
                 definition(Json::parse(result.json), "entry").at("base_bytes") == 6,
             "Unreachable no-effect instructions were promoted to declared padding or hidden by an aggregate policy");
    }
}

void owned_switch_parts(const fs::path& root)
{
    const auto image = parse_pe(testing::lifecycle_switch_bytes());
    auto proved = testing::lifecycle_proved_switch_project(image);
    proved.symbols.push_back({"table-alias", "TablePart", {}, "allocation", Rva{0x1028}, SymbolBinding::Local,
                              SymbolKind::Data, 4});
    auto detail = Json::parse(proved.extra_tables.back().rows.front()[5]);
    detail["aliases"] = Json::array({"table-alias"});
    detail["dependency_digest"] = "";
    proved.extra_tables.back().rows.front()[5] = detail.dump();
    testing::reprove_switch_storage(proved, image);
    save_project_new(proved, root / "proved");
    auto unproved = testing::lifecycle_switch_project(image);
    unproved.symbols.push_back({"inside", "LocalBytes", {}, "allocation", Rva{0x1002}, SymbolBinding::Local,
                                SymbolKind::Data, 1});
    save_project_new(unproved, root / "unproved");
    const auto linked_report = [&](const char* model, bool swapped, bool label = false, bool unproved_label = false) {
        const auto fixture = testing::linked_switch_fixture(swapped, label, unproved_label);
        auto input = fixture.input();
        input.comparison_unit = "module";
        const auto evidence = d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image,
                                                        std::span(&input, 1));
        d::ProjectReportOptions options;
        options.linked_source = d::capture_linked_project_source(evidence, fixture.image);
        return d::project_report(load_project_read_view(root / model), image, options);
    };
    const auto result = linked_report("proved", false);
    const auto report = Json::parse(result.json);
    const auto table = std::ranges::find_if(report.at("symbols"), [](const auto& row) { return row.at("id") == "definition:table"; });
    need(table != report.at("symbols").end() && table->at("function_storage_owner_id") == "function" &&
             table->at("function_storage_owner_name") == "_switch" && table->at("disposition") == "view" &&
             table->at("count_symbol") == false && table->at("coverage_target_bytes") == 0 &&
             table->at("target_rva") == 0x1024 && table->at("target_bytes") == 8 && table->at("strict_percent").is_null(),
         "A verified table acquired a separate pairing, score or coverage");
    need(result.totals.symbols == 1 && result.totals.denominator == 42 && result.totals.strict_percent == 100,
         "The function comparison did not account for the table bytes exactly once");
    const auto changed = linked_report("proved", true);
    need(changed.totals.symbols == 1 && changed.totals.denominator == result.totals.denominator &&
             changed.totals.strict_percent && *changed.totals.strict_percent < 100 &&
             definition(Json::parse(changed.json), "function").at("state") != "exact",
         "Switch-table entry changes disappeared from the owner's comparison");
    const auto labeled = linked_report("proved", false, true);
    need(labeled.totals.symbols == 1 && labeled.threshold_ready && labeled.totals.strict_percent == 100,
         "A verified rebuilt table beyond the function auxiliary extent blocked the report gate");
    const auto nearby = Json::parse(linked_report("proved", false, true, true).json);
    need(std::ranges::any_of(nearby.at("symbols"), [](const auto& row) {
        return row.value("name", "") == "LocalEntry" && row.value("count_symbol", false);
    }), "An unproved rebuilt label within the auxiliary extent disappeared");
    const auto changed_fixture = testing::linked_switch_fixture(true);
    auto changed_input = changed_fixture.input();
    changed_input.comparison_unit = "module";
    const auto link_map = d::parse_link_map(changed_fixture.map_text);
    const auto changed_evidence = d::analyze_linked_objects(link_map, changed_fixture.image, std::span(&changed_input, 1));
    const auto raw = d::compare_linked_images(image, changed_fixture.image);
    d::LinkedTodoInput input;
    input.target = &image;
    input.base = &changed_fixture.image;
    input.raw = &raw;
    input.objects = &changed_evidence;
    input.rows = d::linked_todo_symbols(changed.json).rows;
    need(std::ranges::none_of(input.rows, [](const auto& row) {
        return row.id == "definition:table" || row.id == "definition:table-alias";
    }), "Function storage inspection rows entered To do ownership");
    const auto todo = d::linked_todo(std::move(input));
    need(std::ranges::count_if(todo.items, [](const auto& item) {
        return item.row_id == "definition:function" && item.kind == d::LinkedTodoKind::CodeDiffers && item.bytes == 2;
    }) == 1, "Changed pointer bytes were not charged once to the owner in To do");
    const auto fixture = testing::linked_switch_fixture();
    auto bound = fixture.input();
    bound.comparison_unit = "module";
    const auto evidence = d::analyze_linked_objects(d::parse_link_map(fixture.map_text), fixture.image, std::span(&bound, 1));
    const auto model = load_project_read_view(root / "proved");
    for (const auto selector : {"table", "opaque-switch", "TablePart"}) {
        const auto part = d::compare_selected_linked_symbol(model, image, fixture.image, evidence, "unit", selector,
            {}, "not-an-independent-counterpart", model.diff_configuration(), {}, 8, {});
        need(part.function_part() && part.function_storage_owner_id == "function" && part.unit == "module" &&
                 !part.ready && !part.available && d::linked_symbol_json(part, false).at("strict_percent").is_null(),
             "A verified selected part became a standalone score or tried to pair a counterpart");
    }
    const auto independent = Json::parse(linked_report("unproved", false).json);
    for (const char* id : {"table", "inside"}) {
        const auto& row = definition(independent, id);
        need(row.at("disposition") == "included" && !row.contains("function_storage_owner_id"),
             "An unproved symbol became a function part by address or extent alone");
    }
}
void selected_types(const fs::path& root)
{
    const auto directory = root / "pdb";
    fs::create_directory(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto original = load_pe(fixture.image_path);
    auto project = load_project_snapshot(fixture.root).project();
    project.symbols[0].size = 12;
    const auto target = directory / "sized-project";
    save_project_new(project, target);
    const auto model = load_project_read_view(target);
    const auto object = d::load_coff(fixture.comdat_path);
    const auto map = d::parse_link_map(
        "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
        " Start Length Name Class\n 0003:00000000 00000200H .data DATA\n Address Publics by Value Rva+Base Lib:Object\n"
        " 0003:00000080 _record 00403080 server.obj\n 0003:00000090 _tail 00403090 server.obj\n"
        " entry point at 0001:00000000\n Static symbols\n");
    const d::LinkObjectInput input{"record", "server.obj", object, {}, {}, "unit"};
    const auto evidence = d::analyze_linked_objects(map, original, std::span(&input, 1));
    d::ProjectReportOptions options;
    options.linked_source = d::capture_linked_project_source(evidence, original);
    options.type_servers = d::capture_unit_type_servers({{"unit", fixture.pdb_path}});
    const auto typed = d::project_report(model, original, options);
    const auto document = Json::parse(typed.json);
    const auto& unit = document.at("units").at(0);
    const auto& record = definition(document, "record");
    need(unit.at("base_type_evidence").at("source") == "resolved-type-server" &&
             unit.at("object_sha256") != unit.at("comparison_input_identity") && record.at("data_scope") == "record" &&
             record.at("base_bytes") == 12,
         "Linked prototype discarded independently selected type-server records");
    need(record.at("linked_layout").at("target").at("declared_bytes") == 12 &&
             record.at("linked_layout").at("base").at("declared_bytes") == 32 &&
             record.at("linked_layout").at("declared_size_delta") == 20,
         "Layout observation was replaced by a narrower typed record's scored bytes");
    bool trailing = false;
    for (const auto& row : document.at("symbols"))
        trailing |= row.value("unclassified", false) && row.value("coverage_base_bytes", 0u) > 0;
    need(trailing && typed.totals.data.base_only_bytes >= 20 && !typed.threshold_ready,
         "Record view hid the real linked allocation tail");
    need(object.debug_types().source == d::DebugTypeSource::TypeServer, "Linked type selection mutated the raw object");
}

void emit_types(const fs::path& directory)
{
    need(fs::create_directory(directory), "Type fixture destination must be new");
    testing::PdbDiffFixture fixture(directory);
    auto project = load_project_snapshot(fixture.root).project();
    project.symbols[0].size = 12;
    save_project_new(project, directory / "sized-project");
    const auto image = read_binary(fixture.image_path);
    testing::PdbDiffFixture::write(directory / "linked.exe", image);
    std::ofstream mapping(directory / "linked.map", std::ios::binary);
    mapping << "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
               " Start Length Name Class\n 0003:00000000 00000200H .data DATA\n Address Publics by Value Rva+Base "
               "Lib:Object\n"
               " 0003:00000080 _record 00403080 server.obj\n 0003:00000090 _tail 00403090 server.obj\n"
               " entry point at 0001:00000000\n Static symbols\n";
    std::ofstream manifest(directory / "inputs.json", std::ios::binary);
    manifest
        << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"record","map_object":"server.obj","path":"comdat.obj","unit":"unit"}]})";
    std::ofstream types(directory / "types.csv", std::ios::binary);
    types << "unit,pdb\nunit,selected.pdb\n";
    std::ofstream wrong(directory / "wrong.csv", std::ios::binary);
    wrong << "unit,pdb\nunit,wrong.pdb\n";
}
static int run_all_as_before(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-types") {
            emit_types(argv[2]);
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-switch-parts") {
            const fs::path root = argv[2];
            const auto fixture = testing::linked_switch_fixture(false, true);
            fixture.write_files(root);
            save_project_new(testing::lifecycle_proved_switch_project(fixture.image), root / "project");
            fs::copy_file(root / "linked.exe", root / "original.exe");
            std::ofstream manifest(root / "inputs.json", std::ios::binary);
            manifest.exceptions(std::ios::badbit | std::ios::failbit);
            manifest << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"unit","unit":"module","map_object":"unit.obj","path":"unit.obj"}]})";
            return 0;
        }
        need(argc == 1, "Only --emit-types and --emit-switch-parts are supported with a new directory");
        const auto root =
            fs::temp_directory_path() /
            ("diffzilla-linked-project-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Cannot create owned fixture directory");
        struct Cleanup {
            fs::path path;
            ~Cleanup()
            {
                std::error_code error;
                fs::remove_all(path, error);
            }
        } cleanup{root};
        run(root);
        unit_progress(root / "progress");
        shared_tail(root);
        selected_types(root);
        no_effect_instructions(root);
        std::cout << "Linked project bindings, actual payloads, coverage and shared tail accounting passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"run", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); run(root); }},
        {"unit_progress", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); unit_progress(root / "progress"); }},
        {"shared_tail", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); shared_tail(root); }},
        {"selected_types", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); selected_types(root); }},
        {"no_effect_instructions", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); no_effect_instructions(root); }},
        {"owned_switch_parts", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); owned_switch_parts(root); }},
    });
}
