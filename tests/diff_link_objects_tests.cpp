#include "diff_link_objects_fixture.hpp"
#include "diff_link_inputs.hpp"
#include "diff_link_objects_json.hpp"
#include "diffzilla/diff_link_symbol.hpp"
#include <chrono>
#include <iostream>
#include <source_location>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using ::diffzilla::test::need;
template <class F> void refused(F f, std::source_location l = std::source_location::current())
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool bad = false;
    try {
        f();
    } catch (const ValidationError&) {
        bad = true;
    }
    if (!bad)
        throw std::runtime_error("Expected refusal at line " + std::to_string(l.line()));
}
void tests(const fs::path& root)
{
    testing::LinkObjectsFixture f;
    const auto map = d::parse_link_map(f.map_text);
    auto input = f.input();
    const auto result = d::analyze_linked_objects(map, f.image, std::span(&input, 1));
    need(result.consistent_sections == 3 && result.reserved_sections == 1 && result.matched_fields == 3 &&
             !result.mismatched_fields && !result.unresolved_fields,
         "Linked equations did not reconstruct fixture");
    need(result.consistent_initialized_bytes == 26 && result.consistent_reserved_bytes == 64,
         "Placement byte coverage wrong");
    const auto& fields = result.objects.front().fields;
    need(fields[0].target_value == 0x403000u && fields[0].expected == 0x403004u && fields[1].expected == 0xf6u &&
             fields[2].target_value == 0u && fields[2].expected == 0u &&
             fields[2].target_source == d::LinkTargetSource::ObjectAbsolute,
         "DIR32/REL32/ABS-zero equations wrong");
    {
        // Too little memory: the refusal gives what the objects need and what is available.
        d::LinkObjectLimits small;
        small.retained_bytes = 300 * 1024;
        bool refused_for_size = false;
        try {
            (void)d::analyze_linked_objects(map, f.image, std::span(&input, 1), small);
        } catch (const d::LinkObjectsMemoryError& error) {
            refused_for_size = true;
            const std::string message = error.what();
            need(error.allowed == small.retained_bytes && error.needed > error.allowed, message.c_str());
            need(message.starts_with("Linked objects: the objects, their index and the results need ") &&
                     message.ends_with("; 1 MiB is available"),
                 message.c_str());
        }
        need(refused_for_size, "Objects over the memory limit were read");
        need(d::link_memory_text(1) == "1 MiB" && d::link_memory_text(1024 * 1024) == "1 MiB" &&
                 d::link_memory_text(1024 * 1024 + 1) == "2 MiB",
             "Memory text does not round up to whole MiB");
    }
    const auto json = d::link_objects_json(result, 8192);
    need(json["final_link_resolution"] == false && json["matching_original_byte_credit"] == 0 &&
             json["fields"]["count"] == 3,
         "Projection became original matching credit");
    auto bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[0x201] ^= std::byte{1};
    auto changed = d::analyze_linked_objects(map, parse_pe(bytes), std::span(&input, 1));
    need(changed.mismatched_fields == 1 && changed.mismatched_sections == 1, "Wrong linked field passed");
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[0x210] = std::byte{0x90};
    changed = d::analyze_linked_objects(map, parse_pe(bytes), std::span(&input, 1));
    need(changed.mismatched_fields == 0 && changed.mismatched_sections == 1, "Literal mismatch hidden by relocations");
    const auto code = std::ranges::find(input.object.sections(), ".text", &d::Section::name);
    need(code != input.object.sections().end(), "Fixture code section missing");
    auto negative = f.coff_bytes;
    testing::put32(negative, code->raw_offset + 1, 0xfffffffcu);
    auto negative_input = input;
    negative_input.object = d::parse_coff(negative);
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    testing::put32(bytes, 0x201, 0x402ffc);
    changed = d::analyze_linked_objects(map, parse_pe(bytes), std::span(&negative_input, 1));
    need(changed.matched_fields == 3 && changed.objects[0].fields[0].expected == 0x402ffcu, "Signed addend lost");
    const auto symbol_table = [](const auto& raw) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n != 4; ++n)
            value |= std::to_integer<std::uint32_t>(raw[8 + n]) << (n * 8);
        return value;
    };
    const auto symbol_at = [&](std::string_view name) {
        const auto at = std::ranges::find(input.object.symbols(), name, &d::Symbol::name);
        need(at != input.object.symbols().end(), "Fixture symbol missing");
        return symbol_table(f.coff_bytes) + 18 * at->raw_index;
    };
    auto external = f.coff_bytes;
    const auto absolute_at = symbol_at("__except_list");
    testing::put16(external, absolute_at + 12, 0);
    auto external_input = input;
    external_input.object = d::parse_coff(external);
    auto absolute_provider = f.input("absolute-provider", "not-listed.obj");
    std::vector<d::LinkObjectInput> providers{external_input, absolute_provider};
    changed = d::analyze_linked_objects(map, f.image, providers);
    need(changed.objects[0].fields[2].target_source == d::LinkTargetSource::ProvidedAbsolute &&
             changed.objects[0].fields[2].expected == 0u,
         "Provided ABS zero was not retained as an absolute expression");
    providers.push_back(f.input("other-provider", "also-not-listed.obj"));
    changed = d::analyze_linked_objects(map, f.image, providers);
    need(changed.objects[0].fields[2].state == d::LinkFieldState::Ambiguous,
         "Equal ABS definitions were merged by value");
    external = f.coff_bytes;
    const auto data_at = symbol_at("Data");
    testing::put16(external, data_at + 12, 0);
    testing::put32(external, data_at + 8, 0);
    external_input = input;
    external_input.object = d::parse_coff(external);
    changed = d::analyze_linked_objects(map, f.image, std::span(&external_input, 1));
    need(changed.objects[0].fields[0].target_source == d::LinkTargetSource::MapPublic && changed.matched_fields == 3,
         "Unique MAP external did not supply its observed value");
    // A public COMDAT whose copy the MAP lists under another object was
    // discarded for that copy: the field takes the kept copy's MAP address.
    auto comdat = f.coff_bytes;
    const auto data_section = std::ranges::find(input.object.sections(), ".data", &d::Section::name);
    need(data_section != input.object.sections().end(), "Fixture data section missing");
    const auto data_index = static_cast<std::size_t>(data_section - input.object.sections().begin());
    const auto header = 20 + data_index * 40 + 36;
    std::uint32_t characteristics = 0;
    for (unsigned n = 0; n != 4; ++n)
        characteristics |= std::to_integer<std::uint32_t>(comdat[header + n]) << (n * 8);
    testing::put32(comdat, header, characteristics | 0x1000);
    const auto section_symbol = std::ranges::find_if(input.object.symbols(), [&](const d::Symbol& s) {
        return s.section_symbol && s.section == data_index;
    });
    need(section_symbol != input.object.symbols().end(), "Fixture data section symbol missing");
    comdat[symbol_table(f.coff_bytes) + 18 * (section_symbol->raw_index + 1) + 14] = std::byte{2};
    auto comdat_input = input;
    comdat_input.object = d::parse_coff(comdat);
    need(comdat_input.object.sections()[data_index].selection == 2, "Fixture COMDAT selection was not read");
    auto kept_elsewhere = f.map_text;
    const auto data_row = kept_elsewhere.find("Data 00403000 unit.obj");
    need(data_row != kept_elsewhere.npos, "Data row missing");
    kept_elsewhere.replace(data_row, 22, "Data 00403000 kept.obj");
    const auto kept_map = d::parse_link_map(kept_elsewhere);
    changed = d::analyze_linked_objects(kept_map, f.image, std::span(&comdat_input, 1));
    need(changed.objects[0].fields[0].target_source == d::LinkTargetSource::SelectedComdat &&
             changed.objects[0].fields[0].state == d::LinkFieldState::Matched &&
             changed.objects[0].fields[0].expected == 0x403004u && changed.matched_fields == 3,
         "Discarded COMDAT copy did not resolve to the kept copy");
    need(d::link_objects_json(changed, 8192)["fields"]["rows"][0]["target_source"] == "selected-comdat-copy",
         "Kept COMDAT copy was not named in diagnostics");
    // An ordinary section the MAP does not place says nothing about another copy.
    changed = d::analyze_linked_objects(kept_map, f.image, std::span(&input, 1));
    need(changed.objects[0].fields[0].state == d::LinkFieldState::Unresolved,
         "An unplaced non-COMDAT definition borrowed a MAP public");
    need(!changed.field_placed_sections, "A section whose public name the MAP lists elsewhere was placed from a field");
    // A section with no MAP line takes the one address every field naming it agrees on, when its bytes are there.
    auto no_line = f.map_text;
    const auto line = no_line.find(" 0003:00000000 Data 00403000 unit.obj\n");
    need(line != no_line.npos, "Data line missing");
    no_line.erase(line, 38);
    const auto no_line_map = d::parse_link_map(no_line);
    changed = d::analyze_linked_objects(no_line_map, f.image, std::span(&input, 1));
    need(changed.field_placed_sections == 1 && changed.consistent_sections == 3 && changed.matched_fields == 3 &&
             changed.objects[0].fields[0].target_source == d::LinkTargetSource::FieldPlaced &&
             changed.objects[0].fields[0].state == d::LinkFieldState::Matched &&
             changed.objects[0].sections[data_index].rva == 0x3000u &&
             changed.objects[0].sections[data_index].field_placement == d::LinkFieldPlacement::Placed,
         "A field did not place the section it names");
    const auto placed_json = d::link_objects_json(changed, 8192);
    need(placed_json["fields"]["rows"][0]["target_source"] == "field-placed-section" &&
             placed_json["summary"]["field_placed_sections"] == 1,
         "Field placement was not named in diagnostics");
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    bytes[0x800] ^= std::byte{1};
    changed = d::analyze_linked_objects(no_line_map, parse_pe(bytes), std::span(&input, 1));
    need(!changed.field_placed_sections && changed.field_placement_bytes_differ == 1 &&
             changed.objects[0].sections[data_index].field_placement == d::LinkFieldPlacement::BytesDiffer &&
             changed.objects[0].sections[data_index].state == d::LinkSectionState::Unplaced &&
             changed.objects[0].fields[0].state == d::LinkFieldState::Unresolved,
         "A section was placed where its bytes aren't");
    // A second field naming the section: the same address keeps it, another refuses it.
    const auto retarget = [&](std::string_view name) {
        auto retargeted = f.coff_bytes;
        const auto code_index = static_cast<std::size_t>(code - input.object.sections().begin());
        std::uint32_t table = 0;
        for (unsigned n = 0; n != 4; ++n)
            table |= std::to_integer<std::uint32_t>(retargeted[20 + code_index * 40 + 24 + n]) << (n * 8);
        const auto at = std::ranges::find(input.object.symbols(), name, &d::Symbol::name);
        need(at != input.object.symbols().end(), "Fixture symbol missing");
        testing::put32(retargeted, table + 2 * 10 + 4, static_cast<std::uint32_t>(at->raw_index));
        auto value = input;
        value.object = d::parse_coff(retargeted);
        return value;
    };
    auto second_field = retarget("Data");
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    testing::put32(bytes, 0x20c, 0x403000);
    changed = d::analyze_linked_objects(no_line_map, parse_pe(bytes), std::span(&second_field, 1));
    need(changed.field_placed_sections == 1 && changed.objects[0].fields[2].target_source == d::LinkTargetSource::FieldPlaced &&
             changed.objects[0].fields[2].state == d::LinkFieldState::Matched,
         "Agreeing fields did not place the section");
    testing::put32(bytes, 0x20c, 0x403008);
    changed = d::analyze_linked_objects(no_line_map, parse_pe(bytes), std::span(&second_field, 1));
    need(!changed.field_placed_sections && changed.field_placement_disagreed == 1 &&
             changed.objects[0].sections[data_index].state == d::LinkSectionState::Ambiguous &&
             changed.objects[0].fields[0].state == d::LinkFieldState::Ambiguous,
         "Disagreeing fields placed the section");
    // Reserved storage has no bytes to check.
    auto no_bss = f.map_text;
    const auto bss_line = no_bss.find(" 0003:00000200 Bss 00403200 unit.obj\n");
    need(bss_line != no_bss.npos, "Bss line missing");
    no_bss.erase(bss_line, 37);
    auto bss_field = retarget("Bss");
    bytes = std::vector<std::byte>(f.image.bytes().begin(), f.image.bytes().end());
    testing::put32(bytes, 0x20c, 0x403200);
    changed = d::analyze_linked_objects(d::parse_link_map(no_bss), parse_pe(bytes), std::span(&bss_field, 1));
    need(!changed.field_placed_sections && changed.objects[0].fields[2].state == d::LinkFieldState::Unresolved,
         "Reserved storage was placed from a field");
    std::uint32_t relocations = 0;
    const auto code_index = static_cast<std::size_t>(code - input.object.sections().begin());
    const auto relocation_slot = 20 + code_index * 40 + 24;
    for (unsigned n = 0; n != 4; ++n)
        relocations |= std::to_integer<std::uint32_t>(f.coff_bytes[relocation_slot + n]) << (n * 8);
    auto unsupported = f.coff_bytes;
    testing::put16(unsupported, relocations + 8, 7);
    auto unsupported_input = input;
    unsupported_input.object = d::parse_coff(unsupported);
    changed = d::analyze_linked_objects(map, f.image, std::span(&unsupported_input, 1));
    need(changed.unsupported_fields == 1 && changed.matched_fields == 2 &&
             changed.objects[0].fields[0].actual == 0x403004u,
         "Unsupported relocation gained a symbolic equation or lost observed bytes");
    auto overlapping = f.coff_bytes;
    testing::put32(overlapping, relocations + 10, 1);
    auto overlap_input = input;
    overlap_input.object = d::parse_coff(overlapping);
    changed = d::analyze_linked_objects(map, f.image, std::span(&overlap_input, 1));
    need(changed.unsupported_fields == 2 && changed.matched_fields == 1,
         "Overlap tainted unrelated non-overlapping fields");
    auto nonzero_bss = f.map_text;
    const auto bss_row = nonzero_bss.find("0003:00000200 Bss 00403200");
    need(bss_row != nonzero_bss.npos, "BSS row missing");
    nonzero_bss.replace(bss_row, 26, "0003:00000008 Bss 00403008");
    changed = d::analyze_linked_objects(d::parse_link_map(nonzero_bss), f.image, std::span(&input, 1));
    need(changed.mismatched_sections == 1 && changed.reserved_sections == 0,
         "BSS geometry accepted nonzero initialized bytes");
    const std::vector<std::byte> weak_body{std::byte{0xa1}, std::byte{}, std::byte{},
                                           std::byte{},     std::byte{}, std::byte{0xc3}};
    const auto weak_bytes =
        emit_coff(
            ExportPlan(
                {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{weak_body}}},
                {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                 {"fallback", "Fallback", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}},
                 {"weak", "Data", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"fallback", 2}, {}}},
                {{"weak-field", "code", 1, RelocationKind::Dir32, "weak", 4}}))
            .bytes;
    auto weak_input = input;
    weak_input.object = d::parse_coff(weak_bytes);
    changed = d::analyze_linked_objects(map, f.image, std::span(&weak_input, 1));
    // MS LINK lists the name it bound a weak external to: the MAP public of that name is its address.
    need(changed.objects[0].fields[0].state == d::LinkFieldState::Matched &&
             changed.objects[0].fields[0].target_source == d::LinkTargetSource::MapPublic,
         "Weak primary was not resolved through its MAP public");
    need(d::link_objects_json(changed, 8192)["fields"]["rows"][0]["weak"]["search"] == 2,
         "Weak contract disappeared from diagnostics");
    auto unusual_bss = f.coff_bytes;
    const auto bss = std::ranges::find(input.object.sections(), ".bss", &d::Section::name);
    need(bss != input.object.sections().end(), "BSS section missing");
    const auto bss_index = static_cast<std::size_t>(bss - input.object.sections().begin());
    const auto table_at = static_cast<std::uint32_t>(unusual_bss.size());
    unusual_bss.resize(unusual_bss.size() + 10);
    testing::put32(unusual_bss, 20 + bss_index * 40 + 24, table_at);
    testing::put16(unusual_bss, 20 + bss_index * 40 + 32, 1);
    const auto absolute = std::ranges::find(input.object.symbols(), "__except_list", &d::Symbol::name);
    testing::put32(unusual_bss, table_at + 4, absolute->raw_index);
    testing::put16(unusual_bss, table_at + 8, 0xffff);
    auto bss_input = input;
    bss_input.object = d::parse_coff(unusual_bss);
    changed = d::analyze_linked_objects(map, f.image, std::span(&bss_input, 1));
    need(changed.unsupported_fields == 1 && changed.reserved_sections == 0,
         "Unknown BSS relocation was silently dropped");
    auto duplicate = f.map_text;
    const auto at = duplicate.find(" entry point");
    duplicate.insert(at, " 0001:00000000 Entry 00401000 f unit.obj\n");
    const auto ambiguous_map = d::parse_link_map(duplicate);
    changed = d::analyze_linked_objects(ambiguous_map, f.image, std::span(&input, 1));
    need(changed.ambiguous_sections == 1 && changed.unresolved_fields == 3,
         "Duplicate MAP identities collapsed by equal address");
    const auto original_entry = std::ranges::find(map.symbols(), "Entry", &d::LinkMapSymbol::name)->line;
    input.map_lines = {original_entry};
    changed = d::analyze_linked_objects(ambiguous_map, f.image, std::span(&input, 1));
    need(changed.ambiguous_sections == 0 && changed.unplaced_sections == 3,
         "Explicit line filter guessed other placements");
    input = f.input();
    auto second = f.input("second");
    std::vector<d::LinkObjectInput> aliases{input, second};
    changed = d::analyze_linked_objects(map, f.image, aliases);
    need(changed.ambiguous_sections == 8, "Ambiguous identical origins auto-paired");
    second.map_object = "unlisted.obj";
    aliases = {input, second};
    changed = d::analyze_linked_objects(map, f.image, aliases);
    need(changed.consistent_sections == 3 && changed.unplaced_sections == 4, "Unlisted input borrowed another origin");
    auto budget = d::LinkObjectLimits{};
    budget.inputs = 1;
    refused([&] { (void)d::analyze_linked_objects(map, f.image, aliases, budget); });
    budget = {};
    budget.retained_bytes = 1;
    refused([&] { (void)d::analyze_linked_objects(map, f.image, std::span(&input, 1), budget); });
    budget = {};
    budget.work = 1;
    refused([&] { (void)d::analyze_linked_objects(map, f.image, std::span(&input, 1), budget); });
    NativeTaskControl control;
    control.progress = [&](const auto&) { input.map_object = "changed"; };
    const auto frozen = d::analyze_linked_objects(map, f.image, std::span(&input, 1), {}, &control);
    need(frozen.matched_fields == 3 && frozen.objects[0].input.map_object == "unit.obj",
         "Callback changed owned object inputs");
    input = f.input();
    std::stop_source stop;
    stop.request_stop();
    control = {};
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        (void)d::analyze_linked_objects(map, f.image, std::span(&input, 1), {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Projection ignored cancellation");
    const auto dir = root / "files";
    f.write_files(dir);
    nlohmann::json manifest = {{"schema", "diffzilla.link-inputs"},
                               {"schema_version", 1},
                               {"map_sha256", map.sha256()},
                               {"image_sha256", f.image.sha256()},
                               {"inputs", nlohmann::json::array({{{"id", "unit"},
                                                                  {"map_object", "unit.obj"},
                                                                  {"path", "unit.obj"},
                                                                  {"object_sha256", input.object.sha256()}}})}};
    const auto file = dir / "inputs.json";
    const auto save = [&](const auto& value) {
        const auto text = value.dump();
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out << text;
    };
    save(manifest);
    auto cached_manifest = manifest;
    auto repeated = cached_manifest["inputs"][0];
    repeated["id"] = "same-file";
    cached_manifest["inputs"].push_back(repeated);
    save(cached_manifest);
    const auto cached = d::capture_link_inputs(file, map.sha256(), f.image.sha256());
    need(cached.inputs.size() == 2 &&
             cached.inputs[0].object.raw_bytes().data() == cached.inputs[1].object.raw_bytes().data(),
         "One explicit object path was read/parsed twice");
    save(manifest);
    const auto captured = d::capture_link_inputs(file, map.sha256(), f.image.sha256());
    need(captured.inputs.size() == 1 && captured.inputs[0].object.sha256() == input.object.sha256(),
         "Manifest capture changed object");
    manifest["inputs"][0]["object_sha256"] = std::string(64, 'a');
    save(manifest);
    refused([&] { (void)d::capture_link_inputs(file, map.sha256(), f.image.sha256()); });
    manifest["inputs"][0].erase("object_sha256");
    manifest["inputs"][0]["build"] = "never";
    save(manifest);
    refused([&] { (void)d::capture_link_inputs(file, map.sha256(), f.image.sha256()); });
    need(d::link_objects_json(result, 0)["fields"]["rows"].empty(), "Zero rows truncated aggregate checks incorrectly");
}
// A vftable slot that names a weak external, as VC5 and VC6 write `??_E` with the default `??_G`.
constexpr std::string_view weak_name = "??_EX@@UAEPAXI@Z", default_name = "??_GX@@UAEPAXI@Z",
                           table_name = "??_7X@@6B@";
enum class WeakDefault { Undefined, Defined };
std::vector<std::byte> weak_object(WeakDefault kind)
{
    std::vector<Section> sections;
    if (kind == WeakDefault::Defined)
        sections.push_back({"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}});
    sections.push_back({"data", ".data", Rva{0x3000}, 1, SectionKind::Data, InitializedData{std::vector<std::byte>(4)}});
    diffzilla::Symbol fallback{"g", std::string(default_name), SymbolBinding::External, SymbolKind::Function,
                               UndefinedSymbol{}, {}};
    if (kind == WeakDefault::Defined)
        fallback.location = DefinedSymbol{"code", 0};
    std::vector<diffzilla::Symbol> symbols{
        {"table", std::string(table_name), SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}},
        fallback,
        {"e", std::string(weak_name), SymbolBinding::External, SymbolKind::Function, WeakUndefinedSymbol{"g", 2}, {}}};
    return emit_coff(ExportPlan(std::move(sections), std::move(symbols),
                                {{"slot", "data", 0, RelocationKind::Dir32, "e", 0}}))
        .bytes;
}
PeImage weak_image()
{
    testing::SyntheticPe source;
    source.imports = false;
    source.declare_table = false;
    auto bytes = source.build();
    testing::put32(bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x240);
    bytes[0x300] = std::byte{0xc3};
    testing::put32(bytes, 0x800, 0x401100);
    return parse_pe(std::move(bytes));
}
// `named`: the MAP line of the weak name itself, if any; `fallback`: whether the MAP lists the default.
d::LinkMap weak_map(std::string_view owner, std::optional<std::string_view> named, bool fallback = true)
{
    std::string text = "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
                       " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n"
                       " 0003:00000000 00000240H .data DATA\n Address Publics by Value Rva+Base Lib:Object\n";
    if (fallback)
        text += " 0001:00000100 " + std::string(default_name) + " 00401100 f " + std::string(owner) + "\n";
    if (named)
        text += " 0001:00000" + std::string(*named) + " " + std::string(weak_name) + " 00401" + std::string(*named) +
                " f other.obj\n";
    text += " 0003:00000000 " + std::string(table_name) + " 00403000 weak.obj\n"
            " entry point at 0001:00000000\n Static symbols\n";
    return d::parse_link_map(text);
}
void weak_targets()
{
    const auto image = weak_image();
    const auto input = [](WeakDefault kind) {
        return d::LinkObjectInput{"weak", "weak.obj", d::parse_coff(weak_object(kind)), {}, {}};
    };
    const auto slot = [&](const d::LinkMap& map, WeakDefault kind) {
        auto one = input(kind);
        const auto result = d::analyze_linked_objects(map, image, std::span(&one, 1));
        need(result.objects[0].fields.size() == 1, "Weak slot field missing");
        return result.objects[0].fields[0];
    };
    // MS LINK lists the weak name it bound.
    auto field = slot(weak_map("other.obj", "100"), WeakDefault::Undefined);
    need(field.state == d::LinkFieldState::Matched && field.target_source == d::LinkTargetSource::MapPublic &&
             field.expected == 0x401100u,
         "A weak external listed in the MAP was not resolved through its own name");
    // Without that line, the field takes its default's address: an undefined external through the MAP...
    field = slot(weak_map("other.obj", std::nullopt), WeakDefault::Undefined);
    need(field.state == d::LinkFieldState::Matched && field.target_source == d::LinkTargetSource::WeakDefault &&
             field.expected == 0x401100u,
         "A weak external did not resolve through its undefined default");
    // ...or a definition in the same object.
    field = slot(weak_map("weak.obj", std::nullopt), WeakDefault::Defined);
    need(field.state == d::LinkFieldState::Matched && field.target_source == d::LinkTargetSource::WeakDefault &&
             field.expected == 0x401100u,
         "A weak external did not resolve through its defined default");
    // The MAP and the default disagree.
    field = slot(weak_map("other.obj", "180"), WeakDefault::Undefined);
    need(field.state == d::LinkFieldState::Mismatch, "A weak name and its default with different addresses matched");
    // A default that nothing places says nothing. (The COFF reader refuses a default that is weak too.)
    field = slot(weak_map("other.obj", std::nullopt, false), WeakDefault::Undefined);
    need(field.state == d::LinkFieldState::WeakUnsupported, "An unlisted weak default was resolved");
    auto one = input(WeakDefault::Undefined);
    const auto placed = d::analyze_linked_objects(weak_map("other.obj", std::nullopt), image, std::span(&one, 1));
    need(d::link_objects_json(placed, 8192)["fields"]["rows"][0]["target_source"] == "weak-default",
         "The weak default was not named in diagnostics");
    // The linked slot keeps its weak reference and compares equal to the original's `??_G` slot, as in object mode.
    const auto table = d::find_definition(one.object, table_name);
    need(table.has_value(), "Weak fixture table missing");
    auto linked = d::read_linked_symbol(placed, image, 0, *table);
    need(linked.verified_fields == 1 && !linked.unavailable_fields && linked.input.references.size() == 1 &&
             linked.input.references[0].target_name == weak_name && linked.input.references[0].weak_target &&
             linked.input.references[0].weak_target->fallback_name == default_name,
         "The weak vftable slot was not verified as a weak reference");
    for (const auto& line : linked.input.diagnostics)
        need(!line.starts_with("Unverified"), "The weak vftable slot stayed numeric");
    auto original = linked.input;
    original.references[0].target_name = std::string(default_name);
    original.references[0].weak_target.reset();
    original.references[0].target_address = 0x401100u;
    const auto compared = d::compare(original, linked.input);
    need(compared.strict_percent == 100 && compared.code_only_percent == 100,
         "The weak vftable slot did not compare equal to its default");
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit") {
            testing::LinkObjectsFixture{}.write_files(argv[2]);
            return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
        {"weak_targets", weak_targets},
    });
}
