#include "../src/diff_project.hpp"
#include "../src/diff_object_data.hpp"
#include "../src/diff_code_labels.hpp"
#include "test_case.hpp"
#include "diff_fixture.hpp"
#include "diff_rows_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/alignment.hpp"
#include "switch_storage_lifecycle_fixture.hpp"

#include <chrono>
#include <iostream>

namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
void require(bool value, const char* message) { diffzilla::test::need(value, message); }
d::Object label_object(std::string label = "$L123", unsigned value = 7, int addend = 0,
    std::string host = "Entry", bool tie = false, unsigned count = 1, bool code = false, bool comdat = false,
    bool store = false)
{
    const unsigned start = comdat ? 0 : 4;
    Section text{"text", ".text", Rva{0x1000}, 1, SectionKind::Code,
                 InitializedData{std::vector<std::byte>(16, std::byte{0x90})}};
    std::vector<std::byte> bytes(count * 4);
    if (code) bytes = {std::byte{0x68}, {}, {}, {}, {}, std::byte{0xc3}};
    if (store) bytes = {std::byte{0xc7}, std::byte{0x00}, {}, {}, {}, {}, std::byte{0xc3}};
    Section data{"table", code ? ".text" : ".rdata", Rva{0x2000}, 1,
                 code ? SectionKind::Code : SectionKind::ReadOnlyData, InitializedData{bytes}};
    std::vector<Symbol> symbols{
        {"f", host, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", start}, 6},
        {"l", label, SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"text", value}, {}},
        {"t", "Table", SymbolBinding::External, code ? SymbolKind::Function : SymbolKind::Data,
            DefinedSymbol{"table", 0}, code ? std::optional<std::uint64_t>(bytes.size()) : std::nullopt}};
    if (!comdat) symbols.push_back({"before", "Before", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 4});
    if (tie) symbols.push_back({"tie", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", start}, 6});
    std::vector<Relocation> fields;
    for (unsigned i = 0; i < count; ++i)
        fields.push_back({"r" + std::to_string(i), "table", store ? 2u : code ? 1u : i * 4, RelocationKind::Dir32, "l", addend});
    auto raw = emit_coff(ExportPlan({text, data}, symbols, fields)).bytes;
    if (comdat) {
        const auto object = d::parse_coff(raw);
        const auto& marker = object.symbols()[*d::find_definition(object, label)];
        // The export writer bars a direct reference into another COMDAT. Model the compiler's input here.
        raw[20 + 37] |= std::byte{0x10};
        for (const auto& s : object.symbols()) if (s.section_symbol && s.section == marker.section)
            raw[object.symbol_table_offset() + (s.raw_index + 1) * object.symbol_record_bytes() + 14] = std::byte{2};
        raw[object.symbol_table_offset() + marker.raw_index * object.symbol_record_bytes() + 16] = std::byte{6};
    }
    return d::parse_coff(raw);
}
void handler_labels_skip_project_work(const std::filesystem::path& directory)
{
    testing::DiffFixture fixture(directory);
    const auto model = load_project_read_view(fixture.root);
    constexpr unsigned count = 256;
    std::vector<std::byte> code;
    std::vector<Symbol> symbols;
    std::vector<Relocation> fields;
    for (unsigned i = 0; i < count; ++i) {
        const auto id = std::to_string(i);
        symbols.push_back({"f" + id, "Caller" + id, SymbolBinding::External, SymbolKind::Function,
                           DefinedSymbol{"text", code.size()}, 6});
        symbols.push_back({"l" + id, "$L" + id, SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"eh", i}, {}});
        fields.push_back({"r" + id, "text", code.size() + 1, RelocationKind::Dir32, "l" + id, 0});
        code.insert(code.end(), {std::byte{0x68}, {}, {}, {}, {}, std::byte{0xc3}});
    }
    Section text{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code}};
    Section handlers{"eh", ".text$x", Rva{0x2000}, 1, SectionKind::Code,
                     InitializedData{std::vector<std::byte>(count, std::byte{0xc3})}};
    const auto object = d::parse_coff(emit_coff(ExportPlan({text, handlers}, symbols, fields)).bytes);
    d::CodeLabelIndex labels;
    unsigned visited = 0;
    for (std::size_t i = 0; i < object.symbols().size(); ++i) {
        if (!object.symbols()[i].function()) continue;
        const auto base = d::read_rebuilt_symbol(object, i);
        require(base.references.size() == 1 && base.references.front().target_name.starts_with("$L")
                && !base.references.front().local_target_offset, "Missing handler relocation");
        auto original = base;
        original.native_owner = "code";
        auto& ref = original.references.front();
        ref.target_name = "Entry"; ref.native_target = "entry"; ref.target_address = 0x401000;
        require(!labels.inputs(model, object, i, original, base), "A handler stub acquired a function");
        ++visited;
    }
    require(visited == count && !labels.model_reads && !labels.code_comparisons,
            "Handler stubs caused project reads or a second comparison");
}
void numbered_code_labels(const std::filesystem::path& directory, bool negative)
{
    testing::DiffFixture fixture(directory);
    auto project = fixture.project;
    project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n"},
        {"diff/pairs.csv", "id,unit,target,base_symbol\np,unit,entry,Renamed\n"}});
    save_project_new(project, directory / "paired");
    const auto model = load_project_read_view(fixture.root);
    const auto paired = load_project_read_view(directory / "paired");
    project = fixture.project;
    project.symbols.front().binding = SymbolBinding::Local;
    save_project_new(project, directory / "local");
    const auto local = load_project_read_view(directory / "local");
    project = fixture.project;
    project.symbols.front().rva = Rva{0x1001};
    project.symbols.front().size = 5;
    save_project_new(project, directory / "anchor");
    const auto anchored = load_project_read_view(directory / "anchor");
    const auto check = [&](const d::Object& object, int expected, bool anchor = false, bool renamed = false,
                           bool rejected = false, bool relative = false) {
        const auto index = *d::find_definition(object, "Table");
        auto base = d::read_rebuilt_symbol(object, index);
        if (base.storage != d::Storage::Code) base.extent_source = d::ExtentSource::DebugType;
        auto target = base;
        target.native_owner = "code";
        for (auto& field : target.references) {
            field.target_name = anchor ? "internal" : "Entry";
            field.native_target = anchor ? "anchor:code" : "entry";
            field.target_address = 0x401000;
            field.addend = expected + (anchor ? 1 : 0);
            if (rejected) field.state = d::ReferenceState::Rejected;
            if (relative) field.type = 20;
        }
        const auto before = d::symbol_extent_work();
        const auto labels = d::code_label_inputs(renamed ? paired : anchor ? anchored : model, object, index, target, base);
        require(d::symbol_extent_work() - before < 20, "Every label searched all the functions again");
        if (negative) {
            require(!labels, "An uncertain or unrelated label changed the comparison");
            return;
        }
        require(labels && base.references.front().target_name == "$L123" && base.references.front().native_target.empty(),
                "A code label lost its raw reference or its function");
        const auto result = d::compare(labels->original, labels->rebuilt);
        if (base.storage == d::Storage::Code)
            require(labels->raw_code && labels->raw_code->operand_links.size() == 1, "The raw label lost its operand link");
        require(result.complete && result.established_causes == 0, "A label became a mapping cause");
        if (expected == 3) {
            require(result.strict_percent == 100 && result.code_only_percent == 100, "Equal code labels differ");
        } else {
            require(result.strict_percent == 0 && result.code_only_percent == 0
                && result.data_statistics->state == d::DataState::RelocationDiff
                && labels->rebuilt.annotations.back().find("Entry+0x2 with Entry+0x3") != std::string::npos,
                "Different offsets need both destinations");
            d::CompareOptions options;
            options.target_masks = {{0, 4}};
            require(d::compare(labels->original, labels->rebuilt, options).masked->excluded_fields == 1,
                    "The mask missed a label field");
        }
    };
    if (negative) {
        check(label_object("$Loop"), 3);
        check(label_object("$L"), 3);
        check(label_object("$L1x"), 3);
        check(label_object("ordinary"), 3);
        check(label_object("$L123", 10, -1), 5);
        check(label_object("$L123", 9, 1), 5);
        check(label_object("$L123", 4, -1), 3);
        check(label_object("$L123", 7, 0, "Other"), 3);
        check(label_object("$L123", 7, 0, "Entry", true), 3);
        check(label_object(), 6);
        check(label_object(), 3, false, false, true);
        check(label_object(), 3, false, false, false, true);
        check(label_object(), 3, false, true);
    } else {
        check(label_object(), 3);
        check(label_object(), 2);
        check(label_object("$L123", 8, -1), 3, true);
        check(label_object("$L123", 6, 1, "Renamed"), 3, false, true);
        check(label_object("$L123", 7, 0, "Entry", false, 128), 3);
        check(label_object("$L123", 7, 0, "Entry", false, 1, true), 3);
        check(label_object("$L123", 7, 0, "Entry", false, 1, true, false, true), 3);
        check(label_object("$L123", 3, 0, "Entry", false, 1, false, true), 3);
    }
    const auto object = label_object();
    const auto index = *d::find_definition(object, "Table");
    const auto function = *d::find_definition(object, "Entry");
    const auto at = object.symbol_table_offset() + object.symbols()[function].raw_index * object.symbol_record_bytes();
    std::vector<std::byte> bytes(object.raw_bytes().begin(), object.raw_bytes().end());
    bytes[at + 16] = std::byte{3};
    if (negative) bytes[at + 18 + 4] = std::byte{0};
    const auto rebuilt = d::parse_coff(bytes);
    const auto base = d::read_rebuilt_symbol(rebuilt, index);
    auto target = base;
    target.native_owner = "code";
    auto& field = target.references.front();
    field.native_target = "entry"; field.target_name = "Entry"; field.addend = 3; field.target_address = 0x401000;
    require(d::code_label_inputs(local, rebuilt, index, target, base).has_value() == !negative,
            "A static function needs a stated size");
    require(!d::code_label_inputs(model, rebuilt, index, target, base), "A static matched an external function");
}
void conditional_addresses(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory), "Cannot create conditional address fixture");
    testing::DiffFixture fixture(directory, true);
    const auto model = load_project_read_view(fixture.root);
    d::SymbolInput input;
    d::Reference weak;
    weak.target_name = "_External"; weak.coff_target_location = d::Location::Undefined;
    weak.weak_target = d::WeakReferenceContract{}; weak.weak_target->fallback_name = "G";
    auto ordinary = weak; ordinary.weak_target.reset(); ordinary.coff_undefined_external = true;
    input.references = {weak, ordinary};
    d::resolve_reference_addresses(input, model);
    require(!input.references[0].target_address && input.references[0].native_target.empty()
        && input.references[1].target_address == 0x402000 && input.references[1].native_target == "external",
        "Weak address was resolved by a coincident strong name");
    input.references[0].native_target = "stale-decoration"; input.references[0].target_address = 0x402000;
    d::resolve_reference_addresses(input, model);
    require(input.references[0].native_target.empty() && !input.references[0].target_address,
        "Cached weak input retained an unconditional mapping decoration");
    input.references[0].target_name = "__real@3f800000";
    input.references[0].target_address = 0x402000;
    input.references[0].target_value_hash = "stale-unconditional-value";
    d::capture_real_literal_values(input, load_pe(fixture.image_path));
    require(!input.references[0].target_value_hash, "Conditional weak target retained literal-value evidence");
}

Project multiple_unit_project(Project project)
{
    project.schema_version = 2;
    project.comparison_units = {
        {"primary-tu", "unit", "Primary TU", "unit.obj", {}, {}, {}},
        {"secondary-tu", "unit", "Secondary TU", "secondary.obj", {}, {}, {}}};
    return project;
}
void no_target_has_a_score(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory), "Cannot create no-target fixture");
    testing::DiffFixture fixture(directory, true);
    const auto image = load_pe(fixture.image_path);
    const auto known_model = load_project_read_view(fixture.root);
    Listing known_listing(known_model, &image);
    const auto known = d::project_symbol_input(known_model, image, known_listing, "entry");
    auto project = fixture.project;
    project.references.front().target_id.clear();
    save_project_new(project, directory / "no-target");
    const auto model = load_project_read_view(directory / "no-target");
    Listing listing(model, &image);
    const auto input = d::project_symbol_input(model, image, listing, "entry");
    const auto result = d::compare(input, known);
    require(input.diagnostics.empty() && result.complete && result.strict_percent < 100,
        "A relocation without a target made the comparison unfinished or exact");
    auto unknown = fixture.project;
    unknown.symbols[1].rva.reset();
    save_project_new(unknown, directory / "unknown-address");
    const auto named = load_project_read_view(directory / "unknown-address");
    Listing named_listing(named, &image);
    const auto named_input = d::project_symbol_input(named, image, named_listing, "entry");
    require(!named_input.diagnostics.empty(), "A named target with an unknown address lost its existing check");

}

// MSVC merges .bss into the end of .data: past the section's stored bytes (SizeOfRawData) loading fills zeros, so the
// original has no initializer there whatever the mapping records. Inside the stored bytes the mapping decides; across
// the boundary the comparison says it cannot tell.
void section_header_bss(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory), "Cannot create section header fixture");
    testing::DiffFixture fixture(directory, true);
    auto bytes = read_binary(fixture.image_path);
    testing::put32(bytes, 0x201, 0x403400);
    // .data: 0x200 stored bytes, loaded as 0x800.
    testing::put32(bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x800);
    const auto image = parse_pe(std::move(bytes));
    require(image.sections()[2].raw_size == 0x200 && image.sections()[2].virtual_size == 0x800, "Fixture .data layout changed");
    auto project = fixture.project;
    project.image.sha256 = image.sha256();
    const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
    require(data != project.sections.end(), "Missing fixture data section");
    data->end = 0x3800;
    project.contributions.push_back({"late-data", "unit", data->id, Rva{0x3400}, 0x14, SectionKind::Data, 4});
    project.contributions.push_back({"stored-data", "unit", data->id, Rva{0x3080}, 12, SectionKind::Data, 4});
    project.contributions.push_back({"edge-data", "unit", data->id, Rva{0x31f8}, 0x10, SectionKind::Data, 4});
    project.symbols = {project.symbols[0],
        {"late", "_late", {}, "late-data", Rva{0x3400}, SymbolBinding::External, SymbolKind::Data, 0x14},
        {"stored", "_stored", {}, "stored-data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, 12},
        {"edge", "_edge", {}, "edge-data", Rva{0x31f8}, SymbolBinding::External, SymbolKind::Data, 0x10}};
    project.references = {{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "late", 0, Rva{0x3400}}};
    save_project_new(project, directory / "project-bss");
    const auto model = load_project_read_view(directory / "project-bss");
    Listing listing(model, &image);
    const auto has = [](const d::SymbolInput& input, std::string_view text) {
        return std::ranges::any_of(input.annotations, [&](const auto& line) { return line.find(text) != std::string::npos; });
    };
    const auto late = d::project_symbol_input(model, image, listing, "late", "unit", nullptr, true);
    require(late.storage == d::Storage::Bss && late.bytes.empty() && late.diagnostics.empty(),
            "Storage past SizeOfRawData was not compared as BSS");
    require(has(late, "SizeOfRawData") && has(late, "set the allocation's kind to BSS"),
            "The comparison did not say the header decided the storage");
    d::SymbolInput rebuilt;
    rebuilt.name = "_late"; rebuilt.storage = d::Storage::Bss; rebuilt.size = 0x14; rebuilt.extent_source = d::ExtentSource::Mapping;
    const auto result = d::compare(late, rebuilt);
    require(result.placement_matches && result.complete && result.strict_percent == 100,
            "Original and rebuilt BSS still differ by section");
    const auto stored = d::project_symbol_input(model, image, listing, "stored", "unit", nullptr, true);
    require(stored.storage == d::Storage::Data && stored.bytes.size() == 12 && !has(stored, "SizeOfRawData"),
            "Stored bytes lost the mapping's kind");
    const auto edge = d::project_symbol_input(model, image, listing, "edge", "unit", nullptr, true);
    require(edge.storage == d::Storage::Data && has(edge, "cannot tell"), "A range across SizeOfRawData chose a kind silently");
    const auto entry = d::project_symbol_input(model, image, listing, "entry", "unit", nullptr, true);
    require(entry.references.size() == 1 && entry.references[0].target_storage == d::Storage::Bss,
            "A reference into the zero-filled tail kept the mapping's data kind");
    d::OriginalSelection range, other;
    range.range = d::OriginalRange{Rva{0x3600}, 8};
    other.range = d::OriginalRange{Rva{0x3700}, 8};
    const auto pair = d::compare_original_pair(model, image, range, other, {}, d::CompareOptions{});
    require(pair.target.storage == d::Storage::Bss && pair.target.bytes.empty(), "An unowned range past SizeOfRawData was not BSS");
    const auto diagnostics = check_project(project, {}, &image);
    const auto message = [&](std::string_view id) {
        const auto found = std::ranges::find_if(diagnostics, [&](const auto& d) {
            return d.entity_id == id && d.code == "unbacked-initialized-data"; });
        return found == diagnostics.end() ? std::string{} : found->message;
    };
    require(message("late-data").find("Set its kind to BSS") != std::string::npos, "Check did not say how to fix a data record past SizeOfRawData");
    require(message("edge-data") == "Initialized contribution has no complete file backing", "Check guessed a kind across SizeOfRawData");
    require(message("stored-data").empty(), "Check flagged stored data");
    // A reference with no symbol into the zero-filled tail of edge-data, which starts in stored bytes: the address it
    // points to decides the target's storage, not the allocation's start.
    auto tail_bytes = read_binary(fixture.image_path);
    testing::put32(tail_bytes, 0x201, 0x403204);
    testing::put32(tail_bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x800);
    const auto tail_image = parse_pe(std::move(tail_bytes));
    auto tail = project;
    tail.image.sha256 = tail_image.sha256();
    tail.references = {{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "anchor:edge-data", 0xc, Rva{0x3204}}};
    save_project_new(tail, directory / "project-bss-tail");
    const auto tail_model = load_project_read_view(directory / "project-bss-tail");
    Listing tail_listing(tail_model, &tail_image);
    const auto into_tail = d::project_symbol_input(tail_model, tail_image, tail_listing, "entry", "unit", nullptr, true);
    require(into_tail.references.size() == 1 && into_tail.references[0].target_storage == d::Storage::Bss,
            "A reference into an allocation's zero-filled tail took the storage of the allocation's start");
}

void literal_values(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory),"Cannot create literal fixture");testing::DiffFixture fixture(directory,true);
    for(bool correct:{false,true}) {
        auto bytes=read_binary(fixture.image_path);testing::put32(bytes,testing::SyntheticPe::at(0x2000),correct?0x3f800000:0x40000000);
        const auto image=parse_pe(std::move(bytes));auto project=fixture.project;project.image.sha256=image.sha256();
        project.symbols[1].name="__real@3f800000";
        const auto path=directory/(correct?"matching":"mismatch");save_project_new(project,path);
        const auto model=load_project_read_view(path);Listing listing(model,&image);
        const auto input=d::project_symbol_input(model,image,listing,"entry");
        const auto payload=image.read(Rva{0x2000},4);
        require(input.references[0].target_value_hash==sha256(payload),"Original literal bytes were not captured independently of its name");
        auto external=input;external.native_symbol.clear();external.references[0].native_id.clear();external.references[0].target_value_hash.reset();
        const auto compared=d::compare(input,external);
        require(compared.strict_percent==100 && compared.complete==correct,"Wrong original literal passed matching relocation spelling");
        require(model.work_stats().legacy_materializations==0,"Literal validation flattened the retained project");
    }
}
void literal_field_decisions(const std::filesystem::path& directory) {
    require(std::filesystem::create_directory(directory),"Cannot create literal field fixture");testing::DiffFixture fixture(directory,true);
    auto bytes=read_binary(fixture.image_path);testing::put32(bytes,testing::SyntheticPe::at(0x2000),0x402000);const auto image=parse_pe(std::move(bytes));
    for(auto state:{diffzilla::ReferenceState::Accepted,diffzilla::ReferenceState::Rejected}){
        auto project=fixture.project;project.image.sha256=image.sha256();
        const auto section=std::ranges::find_if(project.sections,[](const auto& s){return s.start.value==0x2000;});
        require(section!=project.sections.end(),"Missing literal field section");
        project.contributions.push_back({"literal-data","unit",section->id,Rva{0x2000},4,SectionKind::ReadOnlyData,4});
        project.symbols[1].name="__real@00402000";project.symbols[1].contribution_id="literal-data";project.symbols[1].size=4;
        project.references.push_back({"scalar-field","literal-data",Rva{0x2000},RelocationKind::Dir32,"external",0,Rva{0x2000}});project.references.back().state=state;
        const auto path=directory/(state==diffzilla::ReferenceState::Accepted?"symbolic":"numeric");save_project_new(project,path);
        const auto model=load_project_read_view(path);Listing listing(model,&image);const auto input=d::project_symbol_input(model,image,listing,"entry");
        require(d::compare(input,input).complete==(state==diffzilla::ReferenceState::Rejected),"Native symbolic decision was erased by literal bits");
    }
}
void anchor_addresses(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory),"Cannot create anchor fixture");
    testing::DiffFixture fixture(directory,true);auto bytes=read_binary(fixture.image_path);
    testing::put32(bytes,0x201,0x402014);const auto image=parse_pe(bytes);
    auto project=fixture.project;project.image.sha256=image.sha256();
    const auto section=std::ranges::find_if(project.sections,[](const auto& row){return row.start.value==0x2000;})->id;
    project.contributions.push_back({"data","unit",section,Rva{0x2000},24,SectionKind::ReadOnlyData,4});
    project.symbols.erase(project.symbols.begin()+1);
    project.symbols.push_back({"packet","_Packet",{},"data",Rva{0x2000},SymbolBinding::External,SymbolKind::Data});
    project.references.front().target_id="anchor:data";project.references.front().addend=20;project.references.front().observed_target=Rva{0x2014};
    const auto root=directory/"anchored-project";save_project_new(project,root);
    const auto snapshot=load_project_snapshot(root);const auto original=ProjectReadView::retain(ProjectRevision(snapshot));
    const auto object=d::parse_coff(emit_coff(prepare_unit_export(project,"unit",image).plan).bytes);
    const auto raw=d::read_rebuilt_symbol(object,*d::find_definition(object,"Entry"));
    require(raw.references.size()==1&&raw.references.front().target_name=="__diffzilla_anchor_data"
        &&!raw.references.front().target_address,"Native anchor fixture lost its raw COFF expression");
    auto cached=raw;d::resolve_reference_addresses(cached,original);
    require(cached.references.front().target_address==0x402000&&cached.references.front().native_target=="anchor:data",
        "Exact contribution anchor did not acquire its mapped original address");
    Listing listing(original,&image);const auto target=d::project_symbol_input(original,image,listing,"entry",{},nullptr,true);
    d::CompareOptions addresses;addresses.criteria.name=false;addresses.criteria.mapped_address=true;
    const auto initial=d::compare(target,cached,addresses);
    require(initial.complete&&initial.strict_percent==100,"Mapped-address comparison cannot compare a native anchor");
    require(target.references.front().target_name=="__diffzilla_anchor_data"&&d::compare(target,cached).strict_percent==100,
        "Live anchor spelling differs from the actual emitted linkage name");
    ProjectEditor editor(snapshot);
    editor.apply("Split referenced allocation",[](Project& p){(void)split_contribution(p,{"data",Rva{0x2008},"tail",{}});});
    const auto split=ProjectReadView::retain(editor.retain_revision());listing.reset(split,&image);
    const auto unchanged=d::project_symbol_input(split,image,listing,"entry",{},nullptr,true);
    d::resolve_reference_addresses(cached,split);
    require(unchanged.references.front().native_target=="anchor:data"&&unchanged.references.front().addend==20
        &&d::compare(unchanged,cached).strict_percent==100,"Splitting silently rebound an existing target/addend decision");
    editor.apply("Explicitly rebind to tail anchor",[](Project& p){p.references.front()=rebind_project_reference(p,"field","anchor:tail");});
    const auto rebound=ProjectReadView::retain(editor.retain_revision());listing.reset(rebound,&image);
    const auto moved=d::project_symbol_input(rebound,image,listing,"entry",{},nullptr,true);
    d::resolve_reference_addresses(cached,rebound);const auto changed=d::compare(moved,cached);
    require(moved.references.front().native_target=="anchor:tail"&&moved.references.front().addend==12
        &&changed.strict_percent<100&&changed.code_only_percent==100&&changed.established_causes>0,
        "Allocation split lost established anchor arithmetic or hid strict differences");
    editor.apply("Remove unused old anchor",[](Project& p){
        std::erase_if(p.symbols,[](const auto& row){return row.id=="packet";});
        std::erase_if(p.contributions,[](const auto& row){return row.id=="data";});
    });
    const auto removed=ProjectReadView::retain(editor.retain_revision());d::resolve_reference_addresses(cached,removed);
    require(!cached.references.front().target_address&&cached.references.front().native_target.empty(),"Removed anchor retained stale address decoration");
    d::resolve_reference_addresses(cached,original);
    require(cached.references.front().target_address==0x402000,"Retained original anchor changed after later edits");
    ProjectEditor collision(snapshot);
    collision.apply("Name collides with generated anchor",[](Project& p){
        p.symbols.push_back({"collision","__diffzilla_anchor_data",{},"data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data});
    });
    d::resolve_reference_addresses(cached,ProjectReadView::retain(collision.retain_revision()));
    require(!cached.references.front().target_address&&cached.references.front().native_target.empty(),"Mapped name collision silently chose an anchor address");
    ProjectEditor alias(snapshot);
    alias.apply("Observed alias collides with generated anchor",[&](Project& p){
        p.symbols.push_back({"other","_Other",{},"data",Rva{0x2004},SymbolBinding::External,SymbolKind::Data});
        p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"source","Anchor alias observation",image.sha256(),"1"}}},
            {"aliases/idrange-00000000-100000000.csv",{"id","symbol","name","source","record"},
                {{"alias","other","__diffzilla_anchor_data","source","1"}}}};
    });
    d::resolve_reference_addresses(cached,ProjectReadView::retain(alias.retain_revision()));
    require(!cached.references.front().target_address&&cached.references.front().native_target.empty(),"Observed alias collision silently chose an anchor address");
    d::resolve_reference_addresses(cached,original);
    std::stop_source stop;stop.request_stop();NativeTaskControl control;control.stop_token=stop.get_token();bool cancelled=false;
    try{d::resolve_reference_addresses(cached,original,&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled&&cached.references.front().target_address==0x402000&&cached.references.front().native_target=="anchor:data",
        "Pre-cancelled address lookup changed an existing capture");
    auto absolute=raw;absolute.references.front().target_absolute_value=0;absolute.references.front().coff_target_location=d::Location::Absolute;absolute.references.front().coff_undefined_external=false;
    d::resolve_reference_addresses(absolute,original);
    require(absolute.references.front().target_absolute_value==0u&&!absolute.references.front().target_address&&absolute.references.front().native_target.empty(),"Anchor lookup replaced a real COFF absolute value");
    for(const auto* name:{"__diffzilla_anchor_missing","__diffzilla_anchor_","data"}){
        auto missing=raw;missing.references.front().target_name=name;d::resolve_reference_addresses(missing,original);
        require(!missing.references.front().target_address&&missing.references.front().native_target.empty(),"Unrelated anchor-like name acquired an address");
    }
    require(original.work_stats().legacy_materializations==0&&split.work_stats().legacy_materializations==0,
        "Anchor resolution flattened a retained mapping");
}
// An image whose Entry at 0x401000 calls 0x401010, and a mapping of two modules with no explicit units. The mapping has no
// reference for the call, and its only _Helper, at 0x401010, is in this module with this binding.
std::vector<std::byte> static_scope_image(const testing::DiffFixture& fixture)
{
    auto bytes = read_binary(fixture.image_path);
    const unsigned char call[] = {0xe8, 0x0b, 0, 0, 0, 0xc3};
    for (std::size_t n = 0; n < sizeof call; ++n) bytes[0x200 + n] = std::byte{call[n]};
    return bytes;
}
Project static_scope_project(const testing::DiffFixture& fixture, const PeImage& image, const char* module, SymbolBinding binding)
{
    auto project = fixture.project;
    project.image.sha256 = image.sha256();
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back({"helper-code", module, project.contributions.front().section_id, Rva{0x1010}, 1,
                                     SectionKind::Code, 1});
    project.symbols.push_back({"helper", "_Helper", {}, "helper-code", Rva{0x1010}, binding, SymbolKind::Function, 1});
    return project;
}
// Your Entry calls its own static _Helper, and the mapping's only _Helper is where the original's Entry calls. In another
// module it is not your static: your call gets no address from it, so the numeric call is no mapping cause. In the unit's
// own module it is, and the call is. The unit comes from the original as project_symbol_input() reads it.
void a_static_of_your_object_takes_no_address_from_another_module(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory), "Cannot create static-scope fixture");
    testing::DiffFixture fixture(directory);
    const auto image = parse_pe(static_scope_image(fixture));
    for (const auto* module : {"other", "unit"}) for (const auto binding : {SymbolBinding::External, SymbolBinding::Local}) {
        auto project = static_scope_project(fixture, image, module, binding);
        project.symbols.push_back({"unowned", "_Unowned", {}, {}, Rva{0x1020}, SymbolBinding::External, SymbolKind::Function, 1});
        const auto root = directory / (std::string(module) + (binding == SymbolBinding::Local ? "-static" : "-external"));
        save_project_new(project, root);
        const auto model = load_project_read_view(root);
        Listing listing(model, &image);
        const auto target = d::project_symbol_input(model, image, listing, "entry", "unit");
        require(target.references.empty(), "The original's call has a mapped reference");
        require(target.native_unit.empty() && d::reference_unit(model, target) == "unit",
                "A project with no explicit units gave no unit for a static of your object");
        d::SymbolInput unowned;
        unowned.native_symbol = "unowned";
        require(d::reference_unit(model, unowned).empty(), "An original no module owns was given a unit");
        const bool own = std::string_view(module) == "unit";
        for (const bool assembled : {false, true}) {
            auto base = target;
            for (unsigned n = 1; n < 5; ++n) base.bytes[n] = std::byte{0};
            d::Reference yours;
            yours.offset = 1; yours.type = 20; yours.width = 4; yours.target_name = "_Helper";
            yours.target_storage = d::Storage::Code; yours.coff_target_location = d::Location::Defined;
            yours.coff_target_own_static = true; yours.state = d::ReferenceState::Accepted; yours.assembled_branch = assembled;
            base.references = {yours};
            auto nameless = base;
            d::resolve_reference_addresses(nameless, model, nullptr, d::reference_unit(model, unowned));
            require(nameless.references.front().target_address == 0x401010, "Without a unit the name no longer decides");
            d::resolve_reference_addresses(base, model, nullptr, d::reference_unit(model, target));
            const auto& field = base.references.front();
            const auto result = d::compare(target, base);
            if (own)
                require(field.target_address == 0x401010 && field.native_target == "helper" && result.complete
                            && result.code_only_percent == 100,
                        "A static of your object lost the address of its own module's symbol");
            else
                require(!field.target_address && field.native_target.empty() && result.code_only_percent < 100
                            && result.established_causes == 0,
                        "A static of your object took the address of another module's symbol");
        }
    }
}
void check(const std::filesystem::path& directory)
{
    testing::DiffFixture fixture(directory);
    const auto snapshot = load_project_snapshot(fixture.root);
    const auto model = ProjectReadView::retain(ProjectRevision(snapshot));
    const auto image = load_pe(fixture.image_path);
    const auto implicit_units = d::project_comparison_units(model);
    require(implicit_units.size() == 1 && implicit_units.front().id == "unit",
            "Implicit report unit policy changed");
    Listing listing(model, &image);
    const auto input = d::project_symbol_input(model, image, listing, "entry", "unit");
    require(input.name == "Entry" && input.native_symbol == "entry" && input.address == 0x401000 && input.size == 6,
        "Mapped identity/geometry changed");
    require(input.extent_source == d::ExtentSource::Mapping && input.bytes.size() == 6, "Mapped extent lost");
    const auto object = d::load_coff(fixture.object_path);
    const auto base = d::read_symbol(object, 1);
    const auto result = d::compare(input, base);
    require(result.strict_percent == 100 && result.complete && result.extent_confirmed, "Project and rebuilt function disagree");
    auto reference = d::Reference{};
    reference.target_name = "Entry"; reference.type = 6;
    auto other = base; other.references = {reference};
    d::resolve_reference_addresses(other, model);
    require(other.references[0].target_address == 0x401000 && other.references[0].native_target == "entry",
        "Exact linkage lookup lost native identity");
    require(d::symbol_unit(model, input) == "unit", "Unit lookup required a stable-ID row index");
    const auto multiple_tus = multiple_unit_project(fixture.project);
    const auto multiple_root = directory / "multiple-project";
    save_project_new(multiple_tus, multiple_root);
    const auto multiple_model = load_project_read_view(multiple_root);
    const auto explicit_units = d::project_comparison_units(multiple_model);
    require(explicit_units.size() == 2 && explicit_units[0].id == "primary-tu" &&
            explicit_units[1].id == "secondary-tu", "Explicit units did not replace the module's implicit unit");
    require(multiple_model.work_stats().legacy_materializations == 0, "Unit inventory flattened the retained model");
    Listing multiple_listing(multiple_model, &image);
    const auto selected_tu = d::project_symbol_input(multiple_model, image, multiple_listing, "entry", {}, nullptr, true, "primary-tu");
    require(selected_tu.native_unit == "primary-tu" && d::compare(selected_tu, base).strict_percent == 100,
        "Explicit physical TU selection lost its owning layout");
    for (const auto* unit : {"", "secondary-tu", "missing-tu"}) {
        bool refused = false;
        try { (void)d::project_symbol_input(multiple_model, image, multiple_listing, "entry", {}, nullptr, true, unit); }
        catch (const ValidationError&) { refused = true; }
        require(refused, "Ambiguous or non-owning physical TU silently supplied a definition");
    }
    const auto explicit_implicit = d::project_symbol_input(model, image, listing, "entry", {}, nullptr, true, "unit");
    require(explicit_implicit.native_unit == "unit" && explicit_implicit.bytes == input.bytes,
        "Explicit implicit-unit selection changed the body");
    require(multiple_model.work_stats().legacy_materializations == 0, "TU selection flattened the retained model");
    ProjectEditor editor(snapshot);
    editor.apply("Rename with observed alias", [&](Project& p) {
        p.symbols.front().name = "Renamed";
        p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic alias", image.sha256(), "1"}}},
            {"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
                {{"alias", "entry", "Entry", "source", "1"}}}};
    });
    auto renamed = ProjectReadView::retain(editor.retain_revision());
    d::resolve_reference_addresses(other, renamed);
    require(other.references[0].target_address == 0x401000 && other.references[0].native_target == "entry", "Observed alias lost native pairing");
    Listing renamed_listing(renamed, &image);
    const auto renamed_input = d::project_symbol_input(renamed, image, renamed_listing, "entry");
    require(d::select_base_symbol(object, renamed, renamed_input) == 1, "Observed alias did not pair a renamed target");
    bool missing_override = false;
    try { (void)d::select_base_symbol(object, renamed, renamed_input, "absent"); }
    catch (const ValidationError&) { missing_override = true; }
    require(missing_override, "Explicit missing pair silently fell back to an alias");
    for (const auto* name : {"__real@fixture", "??_C@fixture", "$SG1", "$T1", "??_Gfixture", "??_Efixture"}) {
        auto generated = renamed_input; generated.name = name;
        bool refused = false;
        try { (void)d::select_base_symbol(object, renamed, generated); }
        catch (const ValidationError&) { refused = true; }
        require(refused, "Compiler literal/destructor acquired an automatic unrelated alias pair");
    }
    editor.apply("Alias collision", [](Project& p) {
        p.contributions.front().size = 7;
        auto other = p.symbols.front(); other.id = "new-owner"; other.name = "Entry";
        other.rva = Rva{0x1006}; other.size = 1; p.symbols.push_back(std::move(other));
    });
    bool collision = false;
    try { (void)d::select_base_symbol(object, ProjectReadView::retain(editor.retain_revision()), renamed_input); }
    catch (const ValidationError&) { collision = true; }
    require(collision && editor.undo(), "Observed alias stole a current unit definition");
    editor.apply("Remove alias", [](Project& p) { p.extra_tables.pop_back(); });
    renamed = ProjectReadView::retain(editor.retain_revision());
    d::resolve_reference_addresses(other, renamed);
    require(!other.references[0].target_address && other.references[0].native_target.empty(), "Cached base decoration survived a changed revision");
    editor.apply("Replace same-named symbol", [](Project& p) {
        auto replacement = p.symbols.front(); replacement.id = "replacement"; replacement.name = "entry";
        p.symbols.clear(); p.symbols.push_back(std::move(replacement));
    });
    auto replaced = ProjectReadView::retain(editor.retain_revision());
    Listing replaced_listing(replaced, &image);
    bool deleted = false;
    try { (void)d::project_symbol_input(replaced, image, replaced_listing, "entry", {}, nullptr, true); }
    catch (const ValidationError&) { deleted = true; }
    require(deleted, "Deleted stable-ID selection fell back to another symbol's name");
    require(d::project_symbol_input(replaced, image, replaced_listing, "entry").native_symbol == "replacement", "Fresh name lookup refused the replacement");
    ProjectEditor scoped(snapshot);
    scoped.apply("Foreign target", [](Project& p) {
        p.modules.push_back({"foreign", "Foreign", "foreign.obj", "modules/foreign.toml"});
        auto contribution = p.contributions.front(); contribution.id = "foreign-code";
        contribution.module_id = "foreign"; contribution.rva = Rva{0x1006}; contribution.size = 1;
        p.contributions.push_back(contribution);
        auto symbol = p.symbols.front(); symbol.id = "foreign-symbol"; symbol.name = "Foreign";
        symbol.contribution_id = "foreign-code"; symbol.rva = Rva{0x1006}; symbol.size = 1;
        p.symbols.push_back(symbol);
        p.references.push_back({"field", "code", Rva{0x1001}, RelocationKind::Dir32, "foreign-symbol"});
    });
    auto scoped_model = ProjectReadView::retain(scoped.retain_revision());
    Listing scoped_listing(scoped_model, &image);
    require(!d::project_symbol_input(scoped_model, image, scoped_listing, "entry").references.front().target_storage,
        "Foreign-module target was treated as a definition in this object");
    const auto switch_image = parse_pe(testing::lifecycle_switch_bytes());
    const auto switch_root = directory / "switch-project";
    save_project_new(testing::lifecycle_switch_project(switch_image), switch_root);
    const auto declared_model=load_project_read_view(switch_root);Listing declared_listing(declared_model,&switch_image);
    const auto declared_data=d::project_symbol_input(declared_model,switch_image,declared_listing,"table");
    require(declared_data.size==8 && declared_data.storage==d::Storage::Code && declared_data.storage_ranges.size()==1
        && declared_data.storage_ranges.front().kind==d::StorageRangeKind::Data
        && std::ranges::any_of(declared_data.annotations,[](const auto& note){return note.find("Mapping-declared data")!=note.npos;}),
        "Explicit data in executable storage was decoded as instructions without a reviewed owner");
    ProjectEditor reviewed(load_project_snapshot(switch_root));
    const auto proof = prepare_function_switch_storage_v2(reviewed.draft(), switch_image, "function",
        testing::lifecycle_switch_detail(switch_image));
    (void)apply_operations(reviewed, testing::lifecycle_switch_adoption(proof), "Adopt comparison envelope", std::nullopt, &switch_image);
    const auto reviewed_model = ProjectReadView::retain(reviewed.retain_revision());
    Listing reviewed_listing(reviewed_model, &switch_image);
    const auto preview = d::project_symbol_input(reviewed_model, switch_image, reviewed_listing, "function");
    require(preview.size == 44 && preview.bytes == switch_image.read(Rva{0x1000},44)
        && preview.storage_ranges.size() == 2 && preview.references.size() == 3 && preview.diagnostics.empty()
        && std::ranges::any_of(preview.annotations,[](const auto& note) { return note.find("Native checked function storage") != note.npos; }),
        "Live preview did not retain its verified comparison envelope");
    require(preview.references.front().native_target == "function" && preview.references.front().addend == 36,
        "Internal table reference differs from the emitted function carrier");
    const auto full = d::compare(preview,preview);
    require(full.complete && full.extent_confirmed && full.strict_percent == 100,
        "Verified typed storage cannot compare against independently supplied matching input");
    auto undecorated = preview; undecorated.storage_ranges.clear();
    require(!d::compare(preview,undecorated).complete && undecorated.storage_ranges.empty(),
        "Live target copied its storage ranges onto an input without range evidence");
    require(reviewed_model.work_stats().legacy_materializations == 0,"Live proof replay flattened its retained revision");
    require(model.work_stats().legacy_materializations == 0, "Diff flattened a retained revision");
    try { (void)d::project_symbol_input(model, image, listing, "entry", "wrong"); }
    catch (const ValidationError&) { return; }
    throw std::runtime_error("Wrong module selection accepted");
}
// Alignment filler is recognized by meaning (4.15): no flag, memory or stack
// effect and only same-value register writes.
void filler_instructions()
{
    const auto filler = [](std::initializer_list<unsigned> values) {
        std::vector<std::byte> bytes;
        for (const auto v : values) bytes.push_back(std::byte(v));
        return code_filler(bytes);
    };
    require(filler({0x90}) && filler({0x8b, 0xc0}) && filler({0x89, 0xc0}) && filler({0x8b, 0xff}),
            "nop and mov r,r are filler");
    require(filler({0x66, 0x90}) && filler({0x87, 0xdb}), "xchg of a register with itself is filler");
    require(filler({0x8d, 0x76, 0x00}) && filler({0x8d, 0xb6, 0, 0, 0, 0}) && filler({0x8d, 0x64, 0x24, 0x00}),
            "lea r,[r+0] forms are filler");
    require(filler({0x8d, 0x49, 0x00, 0x90, 0x8b, 0xc0}), "runs of filler are filler");
    require(!filler({0x0b, 0xc0}) && !filler({0x85, 0xc0}), "flag-setting instructions are never filler");
    require(!filler({0x8b, 0xc1}) && !filler({0x8d, 0x76, 0x01}) && !filler({0x8d, 0x34, 0x36}),
            "a changed register is not filler");
    require(!filler({0xcc}) && !filler({}) && !filler({0x8b}), "int3, empty and truncated bytes are not filler");
}
}
int main(int argc, char** argv)
{
    if (diffzilla::test::runner_arguments(argc, argv)) {
        using diffzilla::test::TempDir;
        return diffzilla::test::run(argc, argv, {
            {"filler_instructions", filler_instructions},
            {"handler_labels_skip_project_work", [] { TempDir root("diffzilla-labels"); handler_labels_skip_project_work(root.path()); }},
            {"numbered_code_labels", [] { TempDir root("diffzilla-labels"); numbered_code_labels(root.path(), false); }},
            {"uncertain_code_labels", [] { TempDir root("diffzilla-labels"); numbered_code_labels(root.path(), true); }},
            {"conditional_addresses", [] { TempDir root("diffzilla-diff-project"); conditional_addresses(root.path() / "conditional-addresses"); }},
            {"check", [] { TempDir root("diffzilla-diff-project"); check(root.path()); }},
            {"a_static_of_your_object_takes_no_address_from_another_module", [] { TempDir root("diffzilla-diff-project");
                a_static_of_your_object_takes_no_address_from_another_module(root.path() / "static-scope"); }},
            {"anchor_addresses", [] { TempDir root("diffzilla-diff-project"); anchor_addresses(root.path() / "anchors"); }},
            {"no_target_has_a_score", [] { TempDir root("diffzilla-diff-project"); no_target_has_a_score(root.path() / "no-target-score"); }},
            {"literal_values", [] { TempDir root("diffzilla-diff-project"); literal_values(root.path() / "literals"); }},
            {"section_header_bss", [] { TempDir root("diffzilla-diff-project"); section_header_bss(root.path() / "section-header-bss"); }},
            {"literal_field_decisions", [] { TempDir root("diffzilla-diff-project"); literal_field_decisions(root.path() / "literal-fields"); }},
        });
    }
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-row-fixture") {
            const auto root=std::filesystem::absolute(argv[2]);std::filesystem::create_directories(root);
            testing::DiffRowsFixture fixture(root);return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-pdb-fixture") {
            const std::filesystem::path directory(argv[2]);
            std::filesystem::create_directories(directory);
            testing::DiffFixture fixture(directory);
            const auto image = load_pe(fixture.image_path);
            auto project = create_project(image, "Synthetic PDB comparison", "original.exe");
            const auto section =
                std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
            require(section != project.sections.end(), "Missing fixture data section");
            require(image.read(Rva{0x3080}, 12) == std::vector<std::byte>(12, std::byte{0x5a}),
                    "Fixture data pattern changed");
            project.modules = {{"unit", "Unit", "server.obj", "modules/unit.toml"}};
            project.contributions = {{"data", "unit", section->id, Rva{0x3080}, 12, SectionKind::Data, 4}};
            project.symbols = {
                {"record", "_record", {}, "data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, {}}};
            save_project_new(project, directory / "data-project");
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-pair-fixture") {
            // Three original functions: the first and third are identical.
            const std::filesystem::path root(argv[2]); std::filesystem::create_directories(root);
            testing::SyntheticPe builder; builder.imports = false; builder.declare_table = false;
            auto bytes = builder.build();
            const std::uint8_t bodies[3] = {1, 2, 1};
            for (std::size_t n = 0; n < 3; ++n) {
                const std::byte body[] = {std::byte{0xb8}, std::byte{bodies[n]}, std::byte{0}, std::byte{0}, std::byte{0},
                                          std::byte{0xc3}};
                std::copy(std::begin(body), std::end(body), bytes.begin() + 0x200 + 0x10 * n);
            }
            const auto image = parse_pe(bytes);
            auto project = create_project(image, "Synthetic original pairs", "original.exe");
            const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
            require(text != project.sections.end(), "Missing fixture text section");
            project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
            const char* names[] = {"first", "second", "third"};
            for (std::uint32_t n = 0; n < 3; ++n) {
                project.contributions.push_back({std::string("code-") + names[n], "unit", text->id,
                                                 Rva{0x1000 + 0x10 * n}, 6, SectionKind::Code, 1});
                project.symbols.push_back({names[n], std::string("_") + names[n], {}, std::string("code-") + names[n],
                                           Rva{0x1000 + 0x10 * n}, SymbolBinding::External, SymbolKind::Function, 6});
            }
            save_project_new(project, root / "project");
            std::ofstream output(root / "original.exe", std::ios::binary);
            output.exceptions(std::ios::badbit | std::ios::failbit);
            output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            std::filesystem::create_directories(argv[2]); testing::DiffFixture fixture(argv[2]); return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-static-scope-fixture") {
            // One image, a project for each place and binding of the mapped _Helper, and your object with the call as a
            // relocation and as an assembler writes it. In both, _Helper is a static in the section of Entry.
            const std::filesystem::path root(argv[2]); std::filesystem::create_directories(root);
            testing::DiffFixture fixture(root);
            const auto write = [&](const std::filesystem::path& file, const std::vector<std::byte>& data) {
                std::ofstream output(file, std::ios::binary); output.exceptions(std::ios::badbit | std::ios::failbit);
                output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            };
            const auto bytes = static_scope_image(fixture);
            const auto image = parse_pe(bytes);
            write(root / "static-scope.exe", bytes);
            for (const auto* module : {"other", "unit"}) for (const auto binding : {SymbolBinding::External, SymbolBinding::Local})
                save_project_new(static_scope_project(fixture, image, module, binding),
                                 root / (std::string(module) + (binding == SymbolBinding::Local ? "-static" : "-external")));
            for (const bool assembled : {false, true}) {
                std::vector<std::byte> body{std::byte{0xe8}, std::byte{assembled ? std::uint8_t{1} : std::uint8_t{0}}, std::byte{0},
                                            std::byte{0}, std::byte{0}, std::byte{0xc3}, std::byte{0xc3}};
                std::vector<Relocation> call;
                if (!assembled) call.push_back({"call", "text", 1, RelocationKind::Rel32, "helper", 0});
                write(root / (assembled ? "assembled.obj" : "relocated.obj"), emit_coff(ExportPlan(
                    {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}}},
                    {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                     {"helper", "_Helper", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"text", 6}, 1}},
                    std::move(call))).bytes);
            }
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--emit-unit-fixture") {
            const std::filesystem::path root(argv[2]); std::filesystem::create_directories(root);
            testing::DiffFixture fixture(root);
            const auto project_root = root / "multiple-project";
            save_project_new(multiple_unit_project(fixture.project), project_root);
            ExportOptions options; options.mode = ExportMode::Unfolded;
            (void)export_project(load_project_snapshot(project_root), load_pe(fixture.image_path), root / "multiple-package", {}, nullptr, options);
            return 0;
        }
        std::cerr << "Unknown arguments\n"; return 2;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
