#include "diff_image_mode.hpp"
#include "diff_numbered_links.hpp"
#include "diff_report_project.hpp"
#include "diff_report_package.hpp"
#include "diff_report_capture.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include "diff_report_owner_progress.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/project_read.hpp"
#include "revision_editor.hpp"
#include "json.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using namespace diffzilla::testing::codeview;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;

void need(bool value, const char* message, const Json* details = nullptr)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (value) return;
    if (details) std::cerr << details->dump(2) << '\n';
    throw std::runtime_error(message);
}
constexpr std::uint32_t text_flags = 0x60500020, data_flags = 0xc0300040, rdata_flags = 0x40300040;
constexpr std::uint8_t external = 2, static_symbol = 3, label = 6;
constexpr std::uint16_t function_type = 0x20;
constexpr std::uint32_t dir32 = 6, rel32 = 20;
bool verify_selected_parity=false;
unsigned fast_certificates=0,full_fallbacks=0;
struct Case {
    fs::path directory;
    std::vector<std::byte> bytes;
    Project project;
    std::vector<RawSection> sections;
    std::vector<RawSymbol> symbols;
    // Logical sections cut out of the image's own, as [start, end) with a name: the rest keeps the PE name.
    std::vector<std::tuple<std::uint32_t, std::uint32_t, std::string>> cuts;
    void cut_sections(Project& current) const
    {
        for (const auto& [start, end, name] : cuts) {
            auto& logical = current.sections;
            const auto at = std::ranges::find_if(logical, [&](const auto& s) { return s.start.value <= start && start < s.end; });
            const auto parent = *at;
            logical.erase(at);
            if (parent.start.value < start) logical.push_back({parent.id, parent.name, parent.start, start});
            logical.push_back({parent.id + "-" + name, name, Rva{start}, end});
            if (end < parent.end) logical.push_back({parent.id + "-tail", parent.name, Rva{end}, parent.end});
        }
    }
    explicit Case(fs::path where) : directory(std::move(where))
    {
        fs::create_directories(directory);
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        project = create_project(parse_pe(bytes), "Links", "original.exe");
        project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", {}, Rva{0x1000}, 0x100, SectionKind::Code, 1},
                                 {"data", "unit", {}, Rva{0x3000}, 0x100, SectionKind::Data, 1}};
    }
    std::uint32_t base() const { return parse_pe(bytes).image_base(); }
    void put(std::uint32_t rva, std::initializer_list<unsigned> values)
    {
        auto at = parse_pe(bytes).file_offset(Rva{rva}, values.size()).value();
        for (const auto value : values) bytes.at(at++) = std::byte(value);
    }
    void put_address(std::uint32_t rva, std::uint32_t target)
    {
        const auto va = base() + target;
        put(rva, {va & 255, (va >> 8) & 255, (va >> 16) & 255, va >> 24});
    }
    void map_function(const char* name, std::uint32_t rva, std::uint64_t size)
    {
        project.symbols.push_back({name, name, {}, "code", Rva{rva}, SymbolBinding::External, SymbolKind::Function, size});
    }
    void map_data(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {})
    {
        project.symbols.push_back({id, name, {}, "data", Rva{rva}, SymbolBinding::Local, SymbolKind::Data, size});
    }
    // Data whose name no module owns.
    void map_unowned(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {})
    {
        project.symbols.push_back({id, name, {}, {}, Rva{rva}, SymbolBinding::Local, SymbolKind::Data, size});
    }
    // What the Diff window and linked mode read: this object against what the mapping gives its unit.
    Json unit_report()
    {
        const auto root = directory / ("mapping" + std::to_string(reports++));
        const auto image = parse_pe(bytes);
        auto current = create_project(image, "Links", "original.exe");
        current.modules = project.modules;
        current.contributions = project.contributions;
        cut_sections(current);
        for (auto& contribution : current.contributions)
            contribution.section_id = std::ranges::find_if(current.sections, [&](const auto& s) { return s.start.value == contribution.rva.value; })->id;
        current.symbols = project.symbols;
        current.references = project.references;
        current.schema_version = project.schema_version;
        current.required_features = project.required_features;
        current.extra_tables = project.extra_tables;
        current.diff_configuration = project.diff_configuration;
        save_project_new(current, root);
        const auto object = directory / ("o" + std::to_string(reports) + ".obj");
        testing::PdbDiffFixture::write(object, finish ? finish(coff(sections, symbols)) : coff(sections, symbols));
        last_root = root;
        last_object = object;
        const auto model = load_project_read_view(root);
        if(check_selected)check_selected(model,image,d::load_coff(object));
        d::ProjectReportOptions options;
        options.unit = "unit";
        options.rebuilt_object = object;
        auto report=Json::parse(d::project_report(model, image, options).json);
        d::ImageModeOptions image_options;
        image_options.rebuilt_object = object; image_options.input_unit = "unit";
        image_options.rebuilt_capture = std::make_shared<const d::Object>(d::load_coff(object));
        const auto image_report = verify_selected_parity ? Json::parse(d::image_mode_report(model, image, image_options).json) : Json();
        if(verify_selected_parity)for(const auto& symbol:model.symbols()) {
            if(!symbol.rva||!d::paired_by_links(symbol.name,symbol.kind))continue;
            Listing listing(model,&image);
            const auto input=d::project_symbol_input(model,image,listing,symbol.id,{},nullptr,true,"unit",d::ProjectCaptureLimits::batch());
            bool complete=false;const auto narrow=d::selected_numbered_links(model,image,d::load_coff(object),input,{},nullptr,{},&complete);
            const auto full=std::ranges::find_if(report.at("symbols"),[&](const auto& row){return row.value("symbol_id",std::string{})==symbol.id;});
            need(full!=report.at("symbols").end(),"Full report omitted a selected numbered symbol");
            if(complete) {
                ++fast_certificates;
                const auto found=std::ranges::find_if(narrow,[&](const auto& outcome){return outcome.rva==symbol.rva->value&&outcome.state!="conflict";});
                need(found!=narrow.end(),"Certified narrow pass omitted the selected link");
                need(full->value("pairing_rule",std::string{})=="link"&&full->at("base_name")==found->name
                    &&full->at("base_symbol_index")==found->symbol,
                    "Certified narrow selection differs from the full report",&*full);
                const auto same = [&](const Json& candidate) {
                    if (candidate.value("name", std::string{}) != found->name) return false;
                    if (candidate.value("state", std::string{}) == "conflict") return false;
                    const auto address = candidate.find("captured_target_rva");
                    if (address != candidate.end() && address->is_number() && *address == found->rva) return true;
                    if (const auto addresses = candidate.find("addresses"); addresses != candidate.end())
                        for (const auto& value : *addresses) if (value.at("rva") == found->rva) return true;
                    return false;
                };
                const auto image_row = std::ranges::find_if(image_report.at("symbols"), same);
                const auto label = std::ranges::find_if(image_report.at("numbered_labels"), same);
                need(image_row != image_report.at("symbols").end() || label != image_report.at("numbered_labels").end(),
                    "Certified narrow pair differs from single-object image mode", &image_report);
                const auto& actual = image_row != image_report.at("symbols").end() ? *image_row : *label;
                need(actual.at("base_symbol_index") == found->symbol,
                        "Certified narrow definition index differs from single-object image mode", &actual);
                need(actual.at("strict_percent") == full->at("strict_percent"),
                    "Certified narrow image-mode score differs from the full oracle", &actual);
            } else ++full_fallbacks;
        }
        return report;
    }
    Json report(bool unit = false, bool evict_other = false)
    {
        const auto root = directory / ("mapping" + std::to_string(reports++));
        // The mapping verifies the image's hash, and tests change its bytes up to the last moment.
        const auto image = parse_pe(bytes);
        auto current = create_project(image, "Links", "original.exe");
        current.modules = project.modules;
        current.contributions = project.contributions;
        cut_sections(current);
        for (auto& contribution : current.contributions)
            contribution.section_id = std::ranges::find_if(current.sections, [&](const auto& s) { return s.start.value == contribution.rva.value; })->id;
        current.symbols = project.symbols;
        if (image_references) current.references = project.references;
        current.diff_configuration=project.diff_configuration;
        save_project_new(current, root);
        const auto object = directory / ("o" + std::to_string(reports) + ".obj");
        testing::PdbDiffFixture::write(object, finish ? finish(coff(sections, symbols)) : coff(sections, symbols));
        d::ImageModeOptions options;
        options.rebuilt_object = object;
        if (unit) options.input_unit = "unit";
        const auto model = load_project_read_view(root);
        if (evict_other) {
            const auto folder = directory / ("objects" + std::to_string(reports)); fs::create_directory(folder);
            fs::copy_file(object, folder / "unit.obj");
            testing::PdbDiffFixture::write(folder / "other.obj", coff({{".data", [] { Bytes bytes; bytes.u(1, 4); return bytes; }(), data_flags, {}}}, {{"Spare", 0, 1, external}}));
            options.rebuilt_object.reset(); options.input_unit.reset(); options.rebuilt_root = folder;
            const auto full = d::image_mode_report(model, image, options);
            options.input_cache_bytes = full.inputs.retained_bytes() * 3 / 4; options.preferred_unit = "unit";
            const auto limited = d::image_mode_report(model, image, options);
            need(limited.inputs.contains("unit.obj") && !limited.inputs.contains("other.obj"), "Numbered eviction fixture did not keep its selected object");
            options.previous_inputs = limited.inputs; options.reuse_inputs = true;
            const auto replay = Json::parse(d::image_mode_report(model, image, options).json);
            const auto expected = Json::parse(full.json);
            Json a = Json::array(), b = Json::array();
            for (const auto& row : expected.at("symbols")) if (row.at("input") == "unit.obj") a.push_back(row);
            for (const auto& row : replay.at("symbols")) if (row.at("input") == "unit.obj") b.push_back(row);
            need(a == b, "Evicting another object changed resident numbered or initializer rows", &replay);
            need(replay.value("scores_out_of_date", false), "Evicted data did not flag the report");

            options.previous_inputs = {};
            options.reuse_inputs = false;
            options.input_cache_bytes = 1;
            const auto evicted = d::image_mode_report(model, image, options);
            need(evicted.inputs.resident_count() == 0, "The numbered input was still resident");

            detail::RevisionEditor editor(load_project_snapshot(root));
            ModulePatch rename;
            rename.name = "Renamed unit";
            editor.apply(std::vector<Operation>{ModuleOperation{"unit", EditMode::Update, rename}}, "Rename fixture module");
            options.reread_evicted = true;
            for (const bool context_changed : {false, true}) {
                if (context_changed) {
                    ModulePatch spare;
                    spare.name = "Spare";
                    spare.object_path = "other.obj";
                    editor.apply(std::vector<Operation>{ModuleOperation{"spare", EditMode::Add, spare}}, "Bind the spare object");
                }
                const auto cold = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
                need(cold.at("summary").at("numbered_links").at("bytes_match") > 0, "The cold run did not solve a numbered link");
                for (const bool rebind : {false, true}) {
                    auto refresh = options;
                    refresh.previous_inputs = evicted.inputs;
                    refresh.reuse_inputs = true;
                    refresh.rebind_retained = rebind;
                    const auto updated = Json::parse(d::image_mode_report(editor.draft(), image, refresh).json);
                    need(updated.at("symbols") == cold.at("symbols") && updated.at("numbered_labels") == cold.at("numbered_labels") &&
                             updated.at("summary") == cold.at("summary"), "Refreshing evicted inputs differs from a cold numbered comparison");
                    need(updated.at("summary").at("incomplete") == 0 && !updated.value("scores_out_of_date", false),
                         "The refresh returned incomplete or out-of-date scores");
                }
            }

            const auto numbered_input = folder / "unit.obj";
            fs::last_write_time(numbered_input, fs::last_write_time(numbered_input) + std::chrono::seconds(2));
            options.previous_inputs = evicted.inputs;
            options.reuse_inputs = true;
            options.rebind_retained = true;
            const auto stale = Json::parse(d::image_mode_report(editor.draft(), image, options).json);
            need(stale.value("scores_out_of_date", false), "Rebinding picked up a newer numbered object");
            return replay;
        }
        return Json::parse(d::image_mode_report(model, image, options).json);
    }
    // The package report of the last unit report's mapping and object: the mapping exported, then compared.
    Json package_report()
    {
        const auto image = load_pe_bytes();
        const auto packet = directory / ("packet" + std::to_string(reports++));
        export_project(load_project_snapshot(last_root), image, packet);
        d::ProjectReportOptions options;
        options.unit = "unit";
        options.rebuilt_object = last_object;
        return Json::parse(d::package_report(d::load_package(packet), options, &image).json);
    }
    PeImage load_pe_bytes() const { return parse_pe(bytes); }
    std::function<void(const ProjectReadView&,const PeImage&,const d::Object&)> check_selected;
    // Image mode reads the mapping's references too: initializer slots and the fields of code.
    bool image_references = false;
    fs::path last_root, last_object;
    int reports = 0;
    // Changes the object's bytes after they are written, for records the plain writer has no field for.
    std::function<std::vector<std::byte>(std::vector<std::byte>)> finish;
};
// The last symbol becomes the section symbol of `section` (counting from 1) with a COMDAT record, so the one
// definition in that section states its size. The writer gives no symbol an auxiliary record; this adds one.
std::vector<std::byte> comdat_section(std::vector<std::byte> bytes, unsigned section)
{
    const auto get = [&](std::size_t at) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n < 4; ++n) value |= std::to_integer<std::uint32_t>(bytes.at(at + n)) << (8 * n);
        return value;
    };
    const auto put = [&](std::size_t at, std::uint32_t value) {
        for (unsigned n = 0; n < 4; ++n) bytes.at(at + n) = std::byte((value >> (8 * n)) & 255);
    };
    const auto header = 20 + 40 * std::size_t(section - 1);
    const auto symbols = get(8), count = get(12);
    const auto last = symbols + 18 * std::size_t(count - 1);
    bytes.at(last + 17) = std::byte{1};
    std::vector<std::byte> aux(18);
    const auto size = get(header + 16);
    for (unsigned n = 0; n < 4; ++n) aux[n] = std::byte((size >> (8 * n)) & 255);
    aux[14] = std::byte{2};
    bytes.insert(bytes.begin() + last + 18, aux.begin(), aux.end());
    put(12, count + 1);
    put(header + 36, get(header + 36) | 0x1000);
    return bytes;
}
Bytes body(std::initializer_list<unsigned> values)
{
    Bytes out;
    for (const auto value : values) out.u(value, 1);
    return out;
}
const Json& row(const Json& report, std::string_view name)
{
    for (const auto& item : report.at("symbols"))
        if (item.at("name").get_ref<const std::string&>() == name) return item;
    std::string names;
    for (const auto& item : report.at("symbols")) names += " " + item.at("name").get<std::string>();
    throw std::runtime_error("Missing row " + std::string(name) + " among" + names + " rejected " + report.at("rejected_inputs").dump());
}

const Json* base_only(const Json& report, std::string_view name)
{
    for (const auto& item : report.at("symbols"))
        if (item.at("state") == "base-only" && item.at("name").get_ref<const std::string&>() == name) return &item;
    return nullptr;
}

// _f pushes the address of a stub, the stub loads a table, and the table names a cleanup: an exception frame.
struct Frame {
    static constexpr std::uint32_t f = 0x1000, cleanup = 0x1010, stub = 0x1020, table = 0x3020;
    explicit Frame(Case& c)
    {
        c.put(f, {0x68, 0, 0, 0, 0, 0xc3});
        c.put_address(f + 1, stub);
        c.put(cleanup, {0xb8, 1, 0, 0, 0, 0xc3});
        c.put(stub, {0xb8, 0, 0, 0, 0, 0xc3});
        c.put_address(stub + 1, table);
        c.put(table, {0x20, 0x05, 0x93, 0x19, 0, 0, 0, 0});
        c.put_address(table + 4, cleanup);
        c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 2, dir32}}},
                      {".text$x", body({0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 0, 0, 0, 0, 0xc3}), text_flags, {{7, 4, dir32}}},
                      {".xdata$x", body({0x20, 0x05, 0x93, 0x19, 0, 0, 0, 0}), data_flags, {{4, 1, dir32}}}};
        c.sections[2].relocations = {{4, 3, dir32}};
        // The rebuilt object numbers them 8, 9 and 1. The original's are numbered 70, 71 and 40.
        c.symbols = {{"_f", 0, 1, external, function_type}, {"$L9", 6, 2, label}, {"$T1", 0, 3, static_symbol}, {"$L8", 0, 2, label}};
        c.sections[0].relocations = {{1, 1, dir32}};
        c.sections[1].relocations = {{7, 2, dir32}};
        c.map_function("_f", f, 6);
    }
};

void a_unit_report_pairs_numbers_by_what_refers_to_them(const fs::path& directory)
{
    Case c(directory);
    Frame frame(c);
    c.project.symbols.push_back({"stub", "$L71", {}, "code", Rva{Frame::stub}, SymbolBinding::Local, SymbolKind::Function, 6});
    c.project.symbols.push_back({"cleanup", "$L70", {}, "code", Rva{Frame::cleanup}, SymbolBinding::Local, SymbolKind::Function, 6});
    c.map_data("table", "$T40", Frame::table, 8);
    c.project.references.push_back({"f-stub", "code", Rva{Frame::f + 1}, RelocationKind::Dir32, "stub", 0, Rva{Frame::stub}});
    c.project.references.push_back({"stub-table", "code", Rva{Frame::stub + 1}, RelocationKind::Dir32, "table", 0, Rva{Frame::table}});
    c.project.references.push_back({"table-cleanup", "data", Rva{Frame::table + 4}, RelocationKind::Dir32, "cleanup", 0, Rva{Frame::cleanup}});
    const auto report = c.unit_report();
    const auto& table = row(report, "$T40");
    need(table.at("pairing_rule") == "link" && table.at("base_name") == "$T1" && table.at("strict_percent") == 100,
         "A table should compare with the rebuilt one its stub refers to", &table);
    need(table.at("analysis_complete") == true && table.at("extent_confirmed") == true, "A linked table has nothing left to settle", &table);
    need(!base_only(report, "$T1"), "A rebuilt table with a counterpart isn't one-sided", &report.at("symbols"));
    const auto& cleanup = row(report, "$L70");
    need(cleanup.at("pairing_rule") == "link" && cleanup.at("base_name") == "$L8" && cleanup.at("state") != "target-only" && cleanup.at("strict_percent") == 100,
         "A cleanup should compare with the label a table names", &cleanup);
    const auto& stub = row(report, "$L71");
    need(stub.at("pairing_rule") == "link" && stub.at("base_name") == "$L9" && stub.at("strict_percent") == 100, "A stub's own reference follows the link", &stub);
    need(row(report, "_f").at("pairing_rule") == "exact linkage name", "What has a name keeps it", &row(report, "_f"));
    const auto& unit = report.at("units").at(0);
    need(unit.at("numbered_links").size() == 3, "The report says how the original's numbers read in this object", &unit);
}

void selected_links_keep_raw_incoming_conflicts_and_numbered_chains(const fs::path& directory)
{
    Case c(directory/"raw");c.put(0x1000,{0xa1,0,0,0,0,0xc3});c.put_address(0x1001,0x3010);
    c.put(0x3010,{1,2,3,4,9,9,9,9});c.map_function("_f",0x1000,6);c.map_data("numbered","$SG70",0x3010,4);
    c.sections={{".text",body({0xa1,0,0,0,0,0xc3}),text_flags,{{1,1,dir32}}},
                {".data",body({1,2,3,4,9,9,9,9}),data_flags,{}}};
    c.symbols={{"_f",0,1,external,function_type},{"$SG8",0,2,static_symbol},{"$SG70",4,2,static_symbol}};
    std::vector<d::NumberedOutcome> selected;
    const auto capture=[&](std::string_view id,const ProjectReadView& model,const PeImage& image,const d::Object& object) {
        Listing listing(model,&image);const auto target=d::project_symbol_input(model,image,listing,id,{},nullptr,true,"unit",d::ProjectCaptureLimits::batch());
        selected=d::selected_numbered_links(model,image,object,target,{});
    };
    c.check_selected=[&](const auto& model,const auto& image,const auto& object){capture("numbered",model,image,object);};
    const auto raw=c.unit_report();
    need(row(raw,"$SG70").at("pairing_rule")=="link"&&row(raw,"$SG70").at("base_name")=="$SG8","Full report lost the unstored incoming operand",&raw);
    need(std::ranges::any_of(selected,[](const auto& value){return value.name=="$SG8"&&value.rva==0x3010&&value.state!="conflict";}),"Selected links lost an unstored incoming operand");
    need(std::ranges::none_of(selected,[](const auto& value){return value.name=="$SG70";}),"Selected links admitted the same-name decoy");
    c.put(0x1010,{0xa1,0,0,0,0,0xc3});c.put_address(0x1011,0x3014);c.map_function("_g",0x1010,6);
    const auto tail=body({0xa1,0,0,0,0,0xc3});c.sections[0].data.insert(c.sections[0].data.end(),tail.begin(),tail.end());
    c.sections[0].relocations.push_back({7,1,dir32});c.symbols.push_back({"_g",6,1,external,function_type});
    c.project.references.push_back({"f-numbered","code",Rva{0x1001},RelocationKind::Dir32,"numbered",0,Rva{0x3010}});
    const auto conflict=c.unit_report();
    need(row(conflict,"$SG70").value("pairing_rule",Json())!="link","Full report accepted a conflicting incoming address",&conflict);
    need(std::ranges::any_of(selected,[](const auto& value){return value.name=="$SG8"&&value.state=="conflict"&&value.addresses.size()==2;}),"Selected links discarded another caller's conflicting address");
    Case chain(directory/"chain");Frame frame(chain);
    chain.project.symbols.push_back({"stub","$L71",{},"code",Rva{Frame::stub},SymbolBinding::Local,SymbolKind::Function,6});
    chain.project.symbols.push_back({"cleanup","$L70",{},"code",Rva{Frame::cleanup},SymbolBinding::Local,SymbolKind::Function,6});
    chain.map_data("table","$T40",Frame::table,8);
    chain.check_selected=[&](const auto& model,const auto& image,const auto& object){capture("table",model,image,object);};
    const auto linked=chain.unit_report();need(row(linked,"$T40").at("pairing_rule")=="link","Full report lost its numbered chain",&linked);
    need(std::ranges::any_of(selected,[](const auto& value){return value.name=="$T1"&&value.rva==Frame::table&&value.state!="conflict";}),"Selected links lost a numbered source chain");
    need(std::ranges::any_of(selected,[](const auto& value){return value.name=="$L8"&&value.rva==Frame::cleanup;}),"Selected row lost the links its own operands need");
}

void a_linked_string_stops_at_its_terminator(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3010);
    c.put(0x3010, {'a', 'b', 0});
    c.map_function("_f", 0x1000, 6);
    c.map_data("text", "$SG70", 0x3010, 3);
    c.project.references.push_back({"f-text", "code", Rva{0x1001}, RelocationKind::Dir32, "text", 0, Rva{0x3010}});
    // Padded to its alignment, as every string in a section is.
    auto strings = body({'a', 'b', 0, 0, 'x', 'y', 0, 0});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", std::move(strings), data_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$SG5", 0, 2, static_symbol}, {"$SG6", 4, 2, static_symbol}};
    const auto report = c.unit_report();
    const auto& text = row(report, "$SG70");
    need(text.at("pairing_rule") == "link" && text.at("base_name") == "$SG5" && text.at("strict_percent") == 100 && text.at("extent_confirmed") == true,
         "A linked string's padding is no difference", &text);
}

void selected_link_scans_past_stored_referrer_in_another_object(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000,{0xa1,0,0,0,0,0xc3});c.put_address(0x1001,0x3010);
    c.put(0x1010,{0xa1,0,0,0,0,0xc3});c.put_address(0x1011,0x3010);
    c.put(0x3010,{1,2,3,4,9,9,9,9});
    c.map_function("_fa",0x1000,6);c.map_function("_fb",0x1010,6);c.map_data("numbered","$SG70",0x3010,4);
    c.project.modules.front().object_path="a.obj";
    c.project.references.push_back({"stored-in-a","code",Rva{0x1001},RelocationKind::Dir32,"numbered",0,Rva{0x3010}});
    // This object is b.obj. Only a.obj's referrer was recorded in the mapping.
    c.sections={{".text",body({0xa1,0,0,0,0,0xc3}),text_flags,{{1,1,dir32}}},
                {".data",body({1,2,3,4,9,9,9,9}),data_flags,{}}};
    c.symbols={{"_fb",0,1,external,function_type},{"$SG8",0,2,static_symbol},{"$SG70",4,2,static_symbol}};
    std::vector<d::NumberedOutcome> selected;
    c.check_selected=[&](const auto& model,const auto& image,const auto& object) {
        Listing listing(model,&image);
        const auto input=d::project_symbol_input(model,image,listing,"numbered",{},nullptr,true,"unit",d::ProjectCaptureLimits::batch());
        selected=d::selected_numbered_links(model,image,object,input,{});
    };
    const auto report=c.unit_report();const auto& full=row(report,"$SG70");
    need(full.at("pairing_rule")=="link"&&full.at("base_name")=="$SG8","Full report lost b.obj's unstored operand",&full);
    need(std::ranges::any_of(selected,[](const auto& outcome){return outcome.name=="$SG8"&&outcome.rva==0x3010&&outcome.state!="conflict";}),
        "A stored referrer in a.obj suppressed b.obj's image scan");
    need(std::ranges::none_of(selected,[](const auto& outcome){return outcome.name=="$SG70";}),"Narrow link picked the same-number decoy");
}

void static_guards_pair_by_links_not_by_number(const fs::path& directory);
void a_renumbered_static_guard_pairs_by_links(const fs::path& directory);
void selected_certificates_agree_with_full_reports_over_mixed_graphs(const fs::path& directory)
{
    verify_selected_parity=true;fast_certificates=full_fallbacks=0;
    struct Reset { ~Reset(){verify_selected_parity=false;} } reset;
    // Includes an unstored code operand, same-number decoys, conflicting
    // incoming operands, and a code -> code -> table -> code chain.
    selected_links_keep_raw_incoming_conflicts_and_numbered_chains(directory/"graphs");
    selected_link_scans_past_stored_referrer_in_another_object(directory/"multi-object");
    // The Symbol page's narrow links pair static guards as the reports do.
    static_guards_pair_by_links_not_by_number(directory/"guards");
    a_renumbered_static_guard_pairs_by_links(directory/"guard-renumbered");
    Case struck(directory/"struck");
    struck.put(0x1000,{0xa1,0,0,0,0,0xc3});struck.put_address(0x1001,0x3010);struck.put(0x3010,{1,2,3,4});
    struck.map_function("_f",0x1000,6);struck.map_data("numbered","$SG70",0x3010,4);
    struck.project.references.push_back({"struck","code",Rva{0x1001},RelocationKind::Dir32,"numbered",0,Rva{0x3010},ReferenceState::Rejected});
    struck.sections={{".text",body({0xa1,0,0,0,0,0xc3}),text_flags,{{1,1,dir32}}},{".data",body({1,2,3,4}),data_flags,{}}};
    struck.symbols={{"_f",0,1,external,function_type},{"$SG8",0,2,static_symbol}};
    bool certificate=true;
    struck.check_selected=[&](const auto& model,const auto& image,const auto& object) {
        Listing listing(model,&image);const auto input=d::project_symbol_input(model,image,listing,"numbered",{},nullptr,true,"unit",d::ProjectCaptureLimits::batch());
        (void)d::selected_numbered_links(model,image,object,input,{},nullptr,{},&certificate);
    };
    (void)struck.unit_report();need(!certificate,"A struck-out field needs the full report's evidence");
    need(fast_certificates>0&&full_fallbacks>=5,"Mixed graphs did not exercise both certified and full-report paths");
}

void padding_after_data_is_left_out_of_its_score(const fs::path& directory)
{
    Case c(directory);
    c.put(0x3010, {1, 2, 3, 4});
    c.map_data("named", "_named", 0x3010, 4);
    // Aligned to 8, so the next symbol can't start any sooner.
    c.sections = {{".data", body({1, 2, 3, 4, 0, 0, 0, 0, 9, 9, 9, 9}), 0xc0400040, {}}};
    c.symbols = {{"_named", 0, 1, external}, {"_next", 8, 1, external}};
    const auto report = c.unit_report();
    const auto& named = row(report, "_named");
    need(named.at("strict_percent") == 100 && named.at("padding_left_out") == 4 && named.at("strict_percent_with_padding") == 50,
         "Padding counted against a data symbol, or the report lost what it scored with it", &named);
    need(named.at("base_bytes") == 4 && named.at("extent_confirmed") == false, "Leaving padding out doesn't prove where a name ends", &named);
}

void a_number_that_came_up_again_is_not_that_definition(const fs::path& directory)
{
    Case c(directory);
    // A table the mapping numbers 1 lives elsewhere, and what refers to the rebuilt $T1 says it's the one numbered 40.
    Frame frame(c);
    c.put(0x3040, {9, 9, 9, 9});
    c.map_data("other", "$T1", 0x3040, 4);
    c.map_data("table", "$T40", Frame::table, 8);
    c.project.symbols.push_back({"stub", "$L71", {}, "code", Rva{Frame::stub}, SymbolBinding::Local, SymbolKind::Function, 6});
    c.project.references.push_back({"f-stub", "code", Rva{Frame::f + 1}, RelocationKind::Dir32, "stub", 0, Rva{Frame::stub}});
    const auto report = c.unit_report();
    need(row(report, "$T40").at("base_name") == "$T1" && row(report, "$T40").at("pairing_rule") == "link", "The link decides", &row(report, "$T40"));
    const auto& other = row(report, "$T1");
    need(other.at("state") == "target-only" && !other.contains("base_name"), "The same number elsewhere has no counterpart", &other);
}

void a_number_with_no_link_stays_unpaired(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0xc3});
    c.put(0x3020, {1, 2, 3, 4});
    c.sections = {{".text", body({0xc3}), text_flags, {}}, {".rdata", body({1, 2, 3, 4}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
    c.map_function("_f", 0x1000, 1);
    c.map_data("table", "$T40", 0x3020, 4);
    const auto report = c.unit_report();
    const auto& table = row(report, "$T40");
    need(table.at("numbered_unpaired") == true && table.at("state") == "incomplete", "Nothing says which this is, and the row says so", &table);
    const auto* rebuilt = base_only(report, "$T1");
    need(rebuilt && !rebuilt->contains("linked"), "Both sides stay what they are", &report.at("symbols"));
}

void a_link_says_where_a_rebuilt_definition_went(const fs::path& directory)
{
    Case c(directory);
    // The mapping has nothing numbered at the address the paired function's operand holds.
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put(0x3020, {1, 2, 3, 4});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".rdata", body({1, 2, 3, 4}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
    c.map_function("_f", 0x1000, 6);
    c.project.contributions.back().size = 0x10;
    const auto report = c.unit_report();
    const auto* rebuilt = base_only(report, "$T1");
    need(rebuilt && rebuilt->at("linked").at("rva") == 0x3020 && rebuilt->at("linked").at("unmapped") == true,
         "A rebuilt definition with nothing mapped there says where it is", &report.at("symbols"));
}

void numbered_code_keeps_its_name_in_a_unit_report(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0xc3});
    c.sections = {{".text", body({0xc3}), text_flags, {}}};
    c.symbols = {{"_$E2", 0, 1, static_symbol, function_type}};
    c.map_function("_$E2", 0x1000, 1);
    const auto report = c.unit_report();
    need(row(report, "_$E2").at("pairing_rule") == "exact linkage name" && row(report, "_$E2").at("strict_percent") == 100,
         "Function scores depend on this name", &row(report, "_$E2"));
}

// Dynamic initializers: two .CRT$XCU slots at 0x3004 name a wrapper each; the first wrapper registers a helper.
struct Initializers {
    static constexpr std::uint32_t slots = 0x3004;
    Case& c;
    explicit Initializers(Case& c, std::uint32_t slot_bytes = 8) : c(c)
    {
        c.project.contributions = {{"code", "unit", {}, Rva{0x1000}, 0x100, SectionKind::Code, 1},
                                   {"data", "unit", {}, Rva{0x3000}, 4, SectionKind::Data, 1},
                                   {"slots", "unit", {}, Rva{slots}, slot_bytes, SectionKind::Data, 1},
                                   {"rest", "unit", {}, Rva{slots + slot_bytes}, 0xfc - slot_bytes, SectionKind::Data, 1}};
        c.cuts = {{slots, slots + slot_bytes, ".CRT$XCU"}};
        c.image_references = true;
    }
    // `B8 value 0 0 0 C3`: a body that says which one it is.
    void body(const char* id, const char* name, std::uint32_t rva, unsigned value)
    {
        c.put(rva, {0xb8, value, 0, 0, 0, 0xc3});
        function(id, name, rva);
    }
    // `68 <helper> C3`: registers the helper.
    void wrapper(const char* id, const char* name, std::uint32_t rva, const char* helper, std::uint32_t helper_rva)
    {
        c.put(rva, {0x68, 0, 0, 0, 0, 0xc3});
        c.put_address(rva + 1, helper_rva);
        function(id, name, rva);
        c.project.references.push_back({std::string(id) + "-push", "code", Rva{rva + 1}, RelocationKind::Dir32, helper, 0, Rva{helper_rva}});
    }
    void function(const char* id, const char* name, std::uint32_t rva)
    {
        c.project.symbols.push_back({id, name, {}, "code", Rva{rva}, SymbolBinding::Local, SymbolKind::Function, 6});
    }
    void slot(std::uint32_t place, const char* target, std::uint32_t rva)
    {
        c.put_address(slots + 4 * place, rva);
        c.project.references.push_back({"slot" + std::to_string(place), "slots", Rva{slots + 4 * place}, RelocationKind::Dir32, target, 0, Rva{rva}});
    }
};
Bytes code(std::initializer_list<std::initializer_list<unsigned>> functions)
{
    Bytes out;
    for (const auto& f : functions)
        for (const auto value : f) out.u(value, 1);
    return out;
}
const Json& unit_row(const Json& report, std::string_view name)
{
    for (const auto& item : report.at("symbols"))
        if (item.at("name").get_ref<const std::string&>() == name && !item.value("base_only", false)) return item;
    throw std::runtime_error("Missing original row " + std::string(name));
}

// The rebuilt object numbers the two helpers the other way round. The slots pair the wrappers, and each wrapper's
// push says which helper is which: the original's _$E2 is the rebuilt _$E3, and its _$E3 the rebuilt _$E2.
void renumbered_initializer_helpers_pair_by_use_site(const fs::path& directory)
{
    Case c(directory);
    Initializers e(c);
    e.wrapper("w1", "_$E1", 0x1000, "h1", 0x1010);
    e.body("h1", "_$E2", 0x1010, 1);
    e.body("h2", "_$E3", 0x1020, 2);
    e.wrapper("w2", "_$E4", 0x1030, "h2", 0x1020);
    e.slot(0, "w1", 0x1000);
    e.slot(1, "w2", 0x1030);
    c.sections = {{".CRT$XCU", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 0, dir32}, {4, 3, dir32}}},
                  {".text", code({{0x68, 0, 0, 0, 0, 0xc3}, {0xb8, 1, 0, 0, 0, 0xc3}, {0xb8, 2, 0, 0, 0, 0xc3}, {0x68, 0, 0, 0, 0, 0xc3}}),
                   text_flags, {{1, 1, dir32}, {19, 2, dir32}}}};
    c.symbols = {{"_$E1", 0, 2, static_symbol, function_type}, {"_$E3", 6, 2, static_symbol, function_type},
                 {"_$E2", 12, 2, static_symbol, function_type}, {"_$E4", 18, 2, static_symbol, function_type}};
    const auto report = c.unit_report();
    for (const auto& [name, rebuilt, rule] : {std::tuple{"_$E1", "_$E1", "slot"}, {"_$E4", "_$E4", "slot"},
                                              std::tuple{"_$E2", "_$E3", "use"}, {"_$E3", "_$E2", "use"}}) {
        const auto& r = unit_row(report, name);
        need(r.at("pairing_rule") == "link" && r.at("base_name") == rebuilt && r.at("strict_percent") == 100,
             "Each initializer pairs with the rebuilt one its slot place or its wrapper's push names", &r);
        (void)rule;
    }
    need(!base_only(report, "_$E2") && !base_only(report, "_$E3"), "No rebuilt helper is left over", &report.at("symbols"));
    const auto& unit = report.at("units").at(0);
    const auto& pairing = unit.at("initializer_pairing");
    need(pairing.at("slot_place") == 2 && pairing.at("use_site") == 2 && pairing.at("name") == 0 &&
             pairing.at("name_refused") == 0 && pairing.at("slot_targets_by_name").empty(),
         "The unit counts how its initializers paired", &unit);
    need(report.at("initializer_pairing").at("use_site") == 2, "The report adds the counts up", &report.at("initializer_pairing"));
    const auto links = unit.at("numbered_links");
    need(std::ranges::any_of(links, [](const Json& l) { return l.at("name") == "_$E2" && l.at("base_name") == "_$E3"; }),
         "The report says how the original's helper numbers read in this object", &unit);
    // Image mode reads the same pairs from the rebuilt side.
    const auto image = c.report(true);
    for (const auto& [rebuilt, original] : {std::pair{"_$E3", "h1"}, {"_$E2", "h2"}}) {
        const auto& r = row(image, rebuilt);
        need(r.at("symbol_id") == original && r.at("pairing_rule") == "link" && r.at("strict_percent") == 100,
             "Image mode gives up the name that the wrappers' pushes contradict", &r);
        need(r.contains("name_refused"), "The row says the name was refused", &r);
    }
}

// As above, and a saved pair gives the rebuilt _$E3 to the original's _$E5 too, so the use-site link of the helper
// _$E2 claims a rebuilt symbol another row claims. Neither pairs, and the counts give both as unpaired, not as paired
// by use site or by name.
void a_use_site_link_that_conflicts_is_not_counted_as_paired(const fs::path& directory)
{
    Case c(directory);
    Initializers e(c);
    e.wrapper("w1", "_$E1", 0x1000, "h1", 0x1010);
    e.body("h1", "_$E2", 0x1010, 1);
    e.body("h2", "_$E3", 0x1020, 2);
    e.wrapper("w2", "_$E4", 0x1030, "h2", 0x1020);
    e.body("h5", "_$E5", 0x1040, 2);
    e.slot(0, "w1", 0x1000);
    e.slot(1, "w2", 0x1030);
    c.project.diff_configuration = with_diff_pair(c.project.diff_configuration, "unit", "h5", "_$E3");
    c.sections = {{".CRT$XCU", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 0, dir32}, {4, 3, dir32}}},
                  {".text", code({{0x68, 0, 0, 0, 0, 0xc3}, {0xb8, 1, 0, 0, 0, 0xc3}, {0xb8, 2, 0, 0, 0, 0xc3}, {0x68, 0, 0, 0, 0, 0xc3}}),
                   text_flags, {{1, 1, dir32}, {19, 2, dir32}}}};
    c.symbols = {{"_$E1", 0, 2, static_symbol, function_type}, {"_$E3", 6, 2, static_symbol, function_type},
                 {"_$E2", 12, 2, static_symbol, function_type}, {"_$E4", 18, 2, static_symbol, function_type}};
    const auto report = c.unit_report();
    const auto& helper = unit_row(report, "_$E2");
    need(helper.at("pairing_rule") == "link" && helper.value("pairing_conflict", false) && helper.at("state") == "incomplete",
         "The helper's link claims the rebuilt symbol the saved pair gives _$E5", &helper);
    need(unit_row(report, "_$E5").value("pairing_conflict", false), "The saved pair claims the same rebuilt symbol",
         &unit_row(report, "_$E5"));
    const auto& unit = report.at("units").at(0);
    const auto& pairing = unit.at("initializer_pairing");
    need(pairing.at("slot_place") == 2 && pairing.at("use_site") == 1 && pairing.at("name") == 0 &&
             pairing.at("name_refused") == 0 && pairing.at("no_pair") == 2,
         "The rows whose pairs conflict are counted as unpaired", &unit);
}

// The rebuilt object numbers every initializer one higher. Its _$E2 is the wrapper the first slot names, so the
// original's helper _$E2 must not pair with it by name: the slot place gave it to the original's _$E1.
// _$E7 has no link either way, and keeps its name.
void a_name_links_contradict_is_refused(const fs::path& directory)
{
    Case c(directory);
    Initializers e(c);
    e.wrapper("w1", "_$E1", 0x1000, "h1", 0x1010);
    e.body("h1", "_$E2", 0x1010, 1);
    e.body("w2", "_$E4", 0x1020, 4);
    e.body("free", "_$E7", 0x1030, 7);
    e.slot(0, "w1", 0x1000);
    e.slot(1, "w2", 0x1020);
    c.sections = {{".CRT$XCU", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 0, dir32}, {4, 2, dir32}}},
                  {".text", code({{0x68, 0, 0, 0, 0, 0xc3}, {0xb8, 1, 0, 0, 0, 0xc3}, {0xb8, 4, 0, 0, 0, 0xc3}, {0xb8, 7, 0, 0, 0, 0xc3}}),
                   text_flags, {{1, 1, dir32}}}};
    c.symbols = {{"_$E2", 0, 2, static_symbol, function_type}, {"_$E3", 6, 2, static_symbol, function_type},
                 {"_$E5", 12, 2, static_symbol, function_type}, {"_$E7", 18, 2, static_symbol, function_type}};
    const auto report = c.unit_report();
    need(unit_row(report, "_$E1").at("base_name") == "_$E2" && unit_row(report, "_$E1").at("strict_percent") == 100,
         "The slot place pairs the wrapper", &unit_row(report, "_$E1"));
    const auto& helper = unit_row(report, "_$E2");
    need(helper.at("pairing_rule") == "link" && helper.at("base_name") == "_$E3" && helper.at("strict_percent") == 100,
         "The wrapper's push pairs the helper, not its namesake", &helper);
    const auto& free = unit_row(report, "_$E7");
    need(free.at("pairing_rule") == "exact linkage name" && free.at("strict_percent") == 100,
         "A name with no link either way still pairs", &free);
    need(report.at("units").at(0).at("initializer_pairing").at("name") == 1, "One initializer paired by name", &report.at("units").at(0));
    // Without the helper's link, the name is all that is left, and links refuse it.
    Case bare(directory / "bare");
    Initializers b(bare);
    bare.bytes = c.bytes;
    b.function("w1", "_$E1", 0x1000);
    b.function("h1", "_$E2", 0x1010);
    b.function("w2", "_$E4", 0x1020);
    b.function("free", "_$E7", 0x1030);
    b.slot(0, "w1", 0x1000);
    b.slot(1, "w2", 0x1020);
    bare.sections = c.sections;
    bare.symbols = c.symbols;
    bare.sections[1].relocations.clear();
    bare.sections[1].data = code({{0xb8, 0, 0, 0, 0, 0xc3}, {0xb8, 1, 0, 0, 0, 0xc3}, {0xb8, 4, 0, 0, 0, 0xc3}, {0xb8, 7, 0, 0, 0, 0xc3}});
    const auto refused = bare.unit_report();
    const auto& lone = unit_row(refused, "_$E2");
    need(lone.at("state") == "target-only" && lone.at("name_refused").at("base_name") == "_$E2" &&
             lone.at("name_refused").at("linked_rva") == 0x1000,
         "The rebuilt _$E2 stands at the original's _$E1, so the name does not pair the original's _$E2", &lone);
    need(refused.at("units").at(0).at("initializer_pairing").at("name_refused") == 1, "The refusal is counted", &refused.at("units").at(0));
    need(unit_row(refused, "_$E7").at("pairing_rule") == "exact linkage name", "The free name still pairs", &unit_row(refused, "_$E7"));
    const auto text = d::project_report(load_project_read_view(bare.last_root), bare.load_pe_bytes(), [&] {
        d::ProjectReportOptions options;
        options.unit = "unit";
        options.rebuilt_object = bare.last_object;
        return options;
    }()).text;
    need(text.find("1 name refused because links place it elsewhere") != std::string::npos, "The text report counts the refusal");
    // The package report refuses the same name: the slot place gave its rebuilt namesake to another initializer.
    const auto package = bare.package_report();
    const auto& packaged = unit_row(package, "_$E2");
    need(packaged.at("state") == "target-only" && packaged.contains("name_refused"), "The package report refuses the name too", &packaged);
    need(unit_row(package, "_$E7").at("pairing_rule") == "exact linkage name", "The package keeps a free name", &unit_row(package, "_$E7"));
    // A report of one unit lists nothing to act on as an empty list, not by leaving the key out.
    need(refused.at("action_required") == Json::array() && package.at("action_required") == Json::array(),
         "A report of one unit always has action_required", &refused.at("action_required"));
    // Image mode: the rebuilt _$E2 row gives up the name and pairs by its slot.
    const auto image = c.report(true);
    const auto& wrapper = row(image, "_$E2");
    need(wrapper.at("symbol_id") == "w1" && wrapper.at("pairing_rule") == "link", "Image mode pairs the rebuilt wrapper by its slot", &wrapper);
    need(row(image, "_$E3").at("symbol_id") == "h1", "Image mode pairs the helper by the wrapper's push", &row(image, "_$E3"));
    need(row(image, "_$E7").at("symbol_id") == "free" && row(image, "_$E7").at("pairing_rule") == "exact",
         "Image mode keeps a free name", &row(image, "_$E7"));
}

// Why slot targets pair by name: the slot lists differ in length, or the mapping's list isn't known.
void slot_targets_by_name_are_counted_by_cause(const fs::path& directory)
{
    const auto build = [](Case& c, bool extra_slot) {
        Initializers e(c);
        e.body("w1", "_$E1", 0x1000, 1);
        e.body("w2", "_$E2", 0x1010, 2);
        e.slot(0, "w1", 0x1000);
        e.slot(1, "w2", 0x1010);
        c.sections = {{".CRT$XCU", extra_slot ? body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) : body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags,
                       extra_slot ? std::vector<std::array<std::uint32_t, 3>>{{0, 0, dir32}, {4, 1, dir32}, {8, 2, dir32}}
                                  : std::vector<std::array<std::uint32_t, 3>>{{0, 0, dir32}, {4, 1, dir32}}},
                      {".text", code({{0xb8, 1, 0, 0, 0, 0xc3}, {0xb8, 2, 0, 0, 0, 0xc3}, {0xb8, 3, 0, 0, 0, 0xc3}}), text_flags, {}}};
        c.symbols = {{"_$E1", 0, 2, static_symbol, function_type}, {"_$E2", 6, 2, static_symbol, function_type},
                     {"_$E3", 12, 2, static_symbol, function_type}};
    };
    Case unequal(directory / "unequal");
    build(unequal, true);
    const auto report = unequal.unit_report();
    const auto& counts = report.at("units").at(0).at("initializer_pairing");
    need(counts.at("slot_targets_by_name").value("unequal_slot_counts", 0) == 2 && counts.at("name") == 2,
         "Two slot targets pair by name because the rebuilt object has a third slot", &counts);
    need(report.at("initializer_pairing").at("slot_targets_by_name").at("unequal_slot_counts") == 2, "The report adds the causes up",
         &report.at("initializer_pairing"));
    Case unknown(directory / "unknown");
    build(unknown, false);
    // A symbol that names the slot piece: the list isn't known.
    unknown.project.symbols.push_back({"named-slot", "_$S3$S9", {}, "slots", Rva{Initializers::slots}, SymbolBinding::Local, SymbolKind::Data, 4});
    const auto unknown_report = unknown.unit_report();
    const auto& unknown_counts = unknown_report.at("units").at(0).at("initializer_pairing");
    need(unknown_counts.at("slot_targets_by_name").value("slot_list_unknown", 0) == 2,
         "Two slot targets have no known slot list", &unknown_counts);
}

void whole_definition_through_a_reference(const fs::path& directory)
{
    Case c(directory);
    // _f pushes $T1, which is longer than an instruction reads, and holds a difference past that.
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    Bytes table;
    for (unsigned n = 0; n < 24; ++n) table.u(n + 1, 1);
    for (unsigned n = 0; n < 24; ++n) c.put(0x3020 + n, {n + 1});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                  {".rdata", table, rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
    c.map_function("_f", 0x1000, 6);
    auto report = c.report();
    (void)c.report(false, true);
    {
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "bytes-match" && linked.at("extent_confirmed") == false && linked.at("pairing_rule") == "link" && linked.at("captured_target_rva") == 0x3020 &&
                 linked.at("target_bytes") == 24 && linked.at("strict_percent") == 100 && linked.at("linked").at("references") == 1 &&
                 linked.at("linked").at("addresses").at(0).at("sources").at(0).at("name") == "_f",
             "A paired function's operand should place and compare a numbered definition", &linked);
        need(report.at("summary").at("numbered_links").at("bytes_match") == 1 && report.at("summary").at("numbered") == 0,
             "The totals should count a linked row", &report.at("summary"));
    }
    c.put(0x3020 + 20, {0xee});
    report = c.report();
    {
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "differing" && linked.at("linked").at("first_difference") == 20 && linked.at("strict_percent") < 100,
             "A difference past what an instruction reads should show", &linked);
        need(report.at("summary").at("measured").at("functions") == 1, "A numbered data row isn't a function", &report.at("summary"));
    }
}

// The original holds int t[10]; your object's $T1 is int t[8] with the same first eight values. A link gives the
// address, not the size: the size is your object's, so the row is not exact. A size the mapping records is compared.
void a_size_taken_from_your_object_is_not_exact(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    for (unsigned n = 0; n < 10; ++n) c.put(0x3020 + 4 * n, {n + 1, 0, 0, 0});
    Bytes eight;
    for (unsigned n = 0; n < 8; ++n) eight.u(n + 1, 4);
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                  {".data", eight, data_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
    c.map_function("_f", 0x1000, 6);
    auto report = c.report();
    {
        const auto& linked = row(report, "$T1");
        need(linked.at("pairing_rule") == "link" && linked.at("captured_target_rva") == 0x3020 && linked.at("strict_percent") == 100 &&
                 linked.at("target_bytes") == 32 && linked.at("extent_confirmed") == false &&
                 linked.at("state") == "bytes-match" && linked.at("effective_state") == "bytes-match" &&
                 linked.at("target_extent_source") == static_cast<int>(d::ExtentSource::FromObject),
             "A size taken from your object confirmed the original's size", &linked);
        need(report.at("summary").at("numbered_links").at("bytes_match") == 1 &&
                 !report.at("summary").at("numbered_links").contains("matched"),
             "The totals should count the row as bytes match with its size unknown", &report.at("summary"));
    }
    c.map_data("t", "_t", 0x3020, 40);
    report = c.report();
    {
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "differing" && linked.at("target_bytes") == 40 && linked.at("strict_percent") < 100 &&
                 linked.at("target_extent_source") == static_cast<int>(d::ExtentSource::Mapping),
             "The size the mapping records was not compared", &linked);
    }
}

// _f pushes $T1. The original holds ten ints at 0x3020; your $T1 is eight of them, alone in a COMDAT section that
// states its size.
Case stated_eight(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    for (unsigned n = 0; n < 10; ++n) c.put(0x3020 + 4 * n, {n + 1, 0, 0, 0});
    Bytes eight;
    for (unsigned n = 0; n < 8; ++n) eight.u(n + 1, 4);
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                  {".data", eight, data_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}, {".data", 0, 2, static_symbol}};
    c.finish = [](std::vector<std::byte> bytes) { return comdat_section(std::move(bytes), 2); };
    c.map_function("_f", 0x1000, 6);
    return c;
}

// Where no module owns the name at the address, a name inside the original, or the end of its allocation, where
// your object's stated size ends is a bound on what is read: neither proves where the original ends.
void a_next_name_or_allocation_end_is_no_end(const fs::path& directory)
{
    {
        auto c = stated_eight(directory / "name");
        c.map_unowned("t", "_t", 0x3020);
        c.map_unowned("inner", "_inner", 0x3040);
        const auto report = c.report();
        const auto& linked = row(report, "$T1");
        need(linked.at("base_extent_source") == static_cast<int>(d::ExtentSource::CoffDataAllocation),
             "The fixture should state your object's size", &linked);
        need(linked.at("strict_percent") == 100 && linked.at("target_bytes") == 32 && linked.at("extent_confirmed") == false &&
                 linked.at("state") == "bytes-match",
             "A name inside the original confirmed its size", &linked);
    }
    {
        auto c = stated_eight(directory / "allocation");
        c.project.contributions[1].size = 0x40;
        c.map_unowned("t", "_t", 0x3020);
        const auto report = c.report();
        const auto& linked = row(report, "$T1");
        need(linked.at("strict_percent") == 100 && linked.at("extent_confirmed") == false && linked.at("state") == "bytes-match",
             "The end of an allocation confirmed the original's size", &linked);
    }
}

// A module owns what a link finds, so it reads as it did before symbols with no module were compared: the
// mapping's _t records no size, the next name is 32 bytes on and your object states 32 bytes, so the size is
// settled. Where the mapping records 40 bytes against your 32, Coverage marks your 32.
void an_owned_numbered_definition_reads_as_before(const fs::path& directory)
{
    {
        auto c = stated_eight(directory / "next");
        c.map_data("t", "_t", 0x3020);
        c.map_data("next", "_next", 0x3040);
        const auto report = c.report();
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "matched" && linked.at("extent_confirmed") == true && linked.at("strict_percent") == 100 &&
                 linked.at("target_bytes") == 32,
             "An owned numbered definition should settle by the next name as before", &linked);
    }
    {
        auto c = stated_eight(directory / "recorded");
        c.map_data("t", "_t", 0x3020, 40);
        const auto report = c.report();
        bool covered = false;
        for (const auto& range : report.at("overview"))
            if (range.at("rva").get<std::uint64_t>() <= 0x3044 && 0x3044 < range.at("rva").get<std::uint64_t>() + range.at("size").get<std::uint64_t>()) {
                need(range.at("state") == "mapped", "Coverage of an owned link should mark your object's bytes as before", &range);
                covered = true;
            }
        need(covered, "Coverage should hold the mapping's bytes", &report.at("overview"));
    }
}

// Two symbols at the address whose names no module owns record different sizes: neither applies, so nothing
// recorded is taken. Sizes that agree apply.
void co_located_sizes_that_disagree_confirm_nothing(const fs::path& directory)
{
    {
        auto c = stated_eight(directory / "disagree");
        c.map_unowned("t", "_t", 0x3020, 40);
        c.map_unowned("head", "_head", 0x3020, 32);
        const auto report = c.report();
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "bytes-match" && linked.at("target_bytes") == 32 &&
                 linked.at("target_extent_source") == static_cast<int>(d::ExtentSource::FromObject),
             "Sizes that disagree at one address should leave the size unconfirmed", &linked);
    }
    {
        auto c = stated_eight(directory / "agree");
        c.map_unowned("t", "_t", 0x3020, 32);
        c.map_unowned("head", "_head", 0x3020, 32);
        const auto report = c.report();
        const auto& linked = row(report, "$T1");
        need(linked.at("state") == "matched" && linked.at("target_extent_source") == static_cast<int>(d::ExtentSource::Mapping),
             "Sizes that agree should be compared", &linked);
    }
}

// Where no module owns the name, the original's side of Coverage is the original's size: 40 recorded bytes against
// your 32 mark 40, and 24 recorded against your 32 mark 24.
void coverage_follows_the_original_size(const fs::path& directory)
{
    const auto state_at = [](const Json& report, std::uint32_t rva) {
        for (const auto& range : report.at("overview"))
            if (range.at("rva").get<std::uint64_t>() <= rva && rva < range.at("rva").get<std::uint64_t>() + range.at("size").get<std::uint64_t>())
                return range.at("state").get<std::string>();
        return std::string{};
    };
    {
        Case c(directory / "longer");
        c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
        c.put_address(0x1001, 0x3020);
        for (unsigned n = 0; n < 10; ++n) c.put(0x3020 + 4 * n, {n + 1, 0, 0, 0});
        Bytes eight;
        for (unsigned n = 0; n < 8; ++n) eight.u(n + 1, 4);
        c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", eight, data_flags, {}}};
        c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
        c.map_function("_f", 0x1000, 6);
        c.map_unowned("t", "_t", 0x3020, 40);
        const auto report = c.report();
        need(row(report, "$T1").at("state") == "differing", "The fixture should differ", &row(report, "$T1"));
        need(state_at(report, 0x3044) == "differing", "Coverage should mark the original's recorded bytes", &report.at("overview"));
    }
    {
        Case c(directory / "shorter");
        c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
        c.put_address(0x1001, 0x3020);
        for (unsigned n = 0; n < 8; ++n) c.put(0x3020 + 4 * n, {n + 1, 0, 0, 0});
        Bytes eight;
        for (unsigned n = 0; n < 8; ++n) eight.u(n + 1, 4);
        c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", eight, data_flags, {}}};
        c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
        c.map_function("_f", 0x1000, 6);
        c.map_unowned("t", "_t", 0x3020, 24);
        const auto report = c.report();
        need(state_at(report, 0x3024) == "differing" && state_at(report, 0x303c) != "differing",
             "Coverage should not mark bytes past the original's recorded size", &report.at("overview"));
    }
}

void the_same_load_at_a_different_offset(const fs::path& directory)
{
    Case c(directory);
    // A1 holds its address at +1, and 8B 05 holds the same load's at +2.
    c.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3, 0x90, 0x90});
    c.put_address(0x1001, 0x3040);
    c.put_address(0x3040, 0);
    c.put(0x3040, {0x11, 0x22, 0x33, 0x44});
    c.sections = {{".text", body({0x8b, 0x05, 0, 0, 0, 0, 0xc3}), text_flags, {{2, 1, dir32}}},
                  {".rdata", body({0x11, 0x22, 0x33, 0x44}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}};
    c.map_function("_f", 0x1000, 6);
    const auto report = c.report();
    const auto& linked = row(report, "$T1");
    need(linked.at("state") == "bytes-match" && linked.at("captured_target_rva") == 0x3040,
         "An operand should be read through the paired arguments", &linked);
}

void a_weak_row_gives_no_link(const fs::path& directory)
{
    Case c(directory);
    // Another register, and a number that isn't an address.
    c.put(0x1000, {0x8b, 0x0d, 0, 0, 0, 0, 0x68, 0x10, 0, 0, 0, 0xc3});
    c.put_address(0x1002, 0x3040);
    c.put(0x3040, {0x11, 0x22, 0x33, 0x44});
    c.sections = {{".text", body({0x8b, 0x15, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{2, 1, dir32}, {7, 2, dir32}}},
                  {".rdata", body({0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}, {"$T2", 4, 2, static_symbol}};
    c.map_function("_f", 0x1000, 12);
    const auto report = c.report();
    need(row(report, "$T1").at("state") == "numbered" && !row(report, "$T1").contains("linked"),
         "A row with another register shouldn't give a link", &row(report, "$T1"));
    need(row(report, "$T2").at("state") == "numbered", "A push of 0x10 isn't an address", &row(report, "$T2"));
    need(report.at("summary").at("numbered_links").at("not_checked") == 2, "Unreached rows stay listed", &report.at("summary"));
}

void data_links_stop_at_a_difference(const fs::path& directory)
{
    Case c(directory);
    // A paired table refers to $T1, then has a byte the rebuilt one doesn't, then refers to $T2.
    c.put_address(0x3000, 0x3080);
    c.put(0x3004, {0x55, 0, 0, 0});
    c.put_address(0x3008, 0x3090);
    c.put(0x3080, {1, 2, 3, 4});
    c.put(0x3090, {5, 6, 7, 8});
    c.sections = {{".data", body({0, 0, 0, 0, 0x66, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 1, dir32}, {8, 2, dir32}}},
                  {".rdata", body({1, 2, 3, 4, 5, 6, 7, 8}), rdata_flags, {}}};
    c.symbols = {{"_table", 0, 1, external}, {"$T1", 0, 2, static_symbol}, {"$T2", 4, 2, static_symbol}};
    c.map_data("table", "_table", 0x3000, 12);
    // This is the owning module's unbound input, not a foreign static-name pair.
    c.project.modules.front().object_path="o1.obj";
    c.project.diff_configuration=parse_diff_configuration({{"diff.toml","schema_version=1\nrebuilt_root='..'\n"}});
    const auto report = c.report();
    need(row(report, "$T1").at("state") == "bytes-match" && row(report, "$T1").at("captured_target_rva") == 0x3080,
         "A field before the difference gives a link", &row(report, "$T1"));
    need(row(report, "$T2").at("state") == "numbered", "An inserted element ends a symbol's links", &row(report, "$T2"));
    c.project.modules.front().object_path="absent-home.obj";
    const auto foreign=c.report();
    need(row(foreign,"_table").at("state")=="unpaired"&&row(foreign,"$T1").at("state")=="numbered",
         "A foreign table must not anchor numbered links through another module's static",&foreign);

}

void exception_tables_through_a_stub(const fs::path& directory, bool mixed = false)
{
    Case c(directory);
    // _f -> a .text$x stub -> $T1 -> $T2 -> a label in the stub section. It's what an EH frame looks like.
    const std::uint32_t f = 0x1000, cleanup = 0x1010, stub = 0x1011, t1 = 0x3020, t2 = 0x3030;
    c.put(f, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(f + 1, stub);
    c.put(cleanup, {0xc3});
    c.put(stub, {0xb8, 0, 0, 0, 0, 0xc3});
    c.put_address(stub + 1, t1);
    c.put(t1, {0x20, 0x05, 0x93, 0x19, 0, 0, 0, 0});
    c.put_address(t1 + 4, t2);
    c.put(t2, {0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0});
    c.put_address(t2 + 4, cleanup);
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 2, dir32}}},
                  {".text$x", body({0xc3, 0xb8, 0, 0, 0, 0, 0xc3}), text_flags, {{2, 3, dir32}}},
                  {".xdata$x", body({0x20, 0x05, 0x93, 0x19, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}), rdata_flags,
                   {{4, 4, dir32}, {12, 5, dir32}}}};
    // Symbol 1 is the cleanup label that $T2 names, and 2 the stub's entry.
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$L8", 0, 2, label}, {"$L9", 1, 2, label},
                 {"$T1", 0, 3, static_symbol}, {"$T2", 8, 3, static_symbol}, {"$L8", 0, 2, label}};
    c.sections[1].relocations = {{2, 3, dir32}};
    c.sections[0].relocations = {{1, 2, dir32}};
    c.sections[2].relocations = {{4, 4, dir32}, {12, 1, dir32}};
    c.symbols.pop_back();
    c.map_function("_f", f, 6);
    const auto start = d::numbered_link_passes();
    const auto report = c.report();
    need(d::numbered_link_passes() - start == 1, "A project with only owned rows must link numbers once");
    if (mixed) {
        c.put(0x3080, {1, 2, 3, 4});
        c.sections.push_back({".rdata", body({1, 2, 3, 4}), rdata_flags, {}});
        c.symbols.push_back({"_unowned", 0, 4, external});
        c.map_unowned("unowned", "_unowned", 0x3080, 4);
        c.project.symbols.back().binding = SymbolBinding::External;
        const auto before = d::numbered_link_passes();
        const auto twice = c.report();
        std::cout << "Mixed numbered passes: " << d::numbered_link_passes() - before << '\n';
        need(d::numbered_link_passes() - before == 2, "A mixed project must keep the separate owned evidence pass");
        const auto labels = [](Json value) {
            for (auto& item : value) item["input"] = "same-object";
            return value;
        };
        need(labels(report.at("numbered_labels")) == labels(twice.at("numbered_labels")),
             "A second link pass changed the owned label order or evidence");
        need(labels(row(report, "_f").at("linked_labels")) == labels(row(twice, "_f").at("linked_labels")),
             "A second link pass reordered labels under their owned function");
    }
    const auto& first = row(report, "$T1");
    const auto& second = row(report, "$T2");
    need(first.at("captured_target_rva") == t1 && first.at("linked").at("addresses").at(0).at("sources").at(0).at("name") == "$L9",
         "A stub's label should pass its link on", &first);
    need(second.at("captured_target_rva") == t2 && second.at("state") == "consistent" && second.at("linked").at("own_link_fields") == 1,
         "A field's own link can't confirm that field", &second);
    need(first.at("state") == "consistent", "$T2 has no source but $T1's field", &first);
    need(report.at("numbered_labels").size() == 2 && report.at("summary").at("numbered_links").at("labels") == 2,
         "Labels are checked though they have no rows", &report.at("numbered_labels"));
    for(const auto& label_row:report.at("numbered_labels"))
        need(label_row.at("base_symbol_index")== (label_row.at("name")=="$L9"?2:1),
             "A numbered label lost its literal definition index",&label_row);
    const auto& function = row(report, "_f");
    need(function.at("strict_percent") < 100 || function.contains("linked_labels"), "A stub shows under what referred to it", &function);
    need(function.at("linked_labels").at(0).at("name") == "$L9", "A stub shows under what referred to it", &function);
    bool any_row = false;
    for (const auto& item : report.at("symbols")) any_row = any_row || item.at("name") == "$L9" || item.at("name") == "$L8";
    need(!any_row, "A label has no row of its own");
}

void static_initializers_start_from_their_slots(const fs::path& directory)
{
    Case c(directory);
    const std::uint32_t e2 = 0x1000, slot = 0x3004, value = 0x3010;
    c.put(e2, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(e2 + 1, value);
    c.put_address(slot, e2);
    c.put(value, {9, 8, 7, 6});
    c.sections = {{".CRT$XCU", body({0, 0, 0, 0}), data_flags, {{0, 1, dir32}}},
                  {".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 2, dir32}}},
                  {".rdata", body({9, 8, 7, 6}), rdata_flags, {}}};
    c.symbols = {{"_$S3$S7", 0, 1, static_symbol}, {"_$E2", 0, 2, static_symbol, function_type}, {"$T5", 0, 3, static_symbol}};
    // The mapping has an older number for the slot and no name for the initializer.
    c.map_data("slot", "_$S3$S999", slot, 4);
    const auto report = c.report(true);
    (void)c.report(true, true);
    const auto& initializer = row(report, "_$E2");
    need(initializer.at("state") == "consistent" && initializer.at("captured_target_rva") == e2 && initializer.at("count_symbol") == true,
         "A slot places what it holds", &initializer);
    need(row(report, "_$S3$S7").at("captured_target_rva") == slot && row(report, "_$S3$S7").at("state") == "consistent",
         "A slot sits at its position, and its field has only itself", &row(report, "_$S3$S7"));
    need(row(report, "$T5").at("state") == "bytes-match" && row(report, "$T5").at("captured_target_rva") == value,
         "An initializer's data follows from it", &row(report, "$T5"));
    need(report.at("summary").at("measured").at("functions") == 1, "Link-paired initializers count as functions in image mode", &report.at("summary"));
    // A slot's module unknown: without a mapped slot it stays not checked.
    Case bare(directory / "bare");
    bare.bytes = c.bytes;
    bare.sections = c.sections;
    bare.symbols = c.symbols;
    const auto unmapped = bare.report(true);
    need(row(unmapped, "_$E2").at("state") == "numbered" && row(unmapped, "$T5").at("state") == "numbered",
         "An initializer nothing reaches stays not checked", &row(unmapped, "_$E2"));
}

// The mapping can give the slots as an allocation in a logical section named .CRT$XCU, with no symbol of their own.
// A slot places an initializer that reads a constant no link places. The rebuilt field names a value: it must be
// the value the original reads, so 90.0 against the original's 45.0 differs and 45.0 matches.
void a_linked_field_naming_a_value_holds_that_value(const fs::path& directory)
{
    for (const auto* name : {"__real@4056800000000000", "__real@4046800000000000"}) {
        Case c(directory / name);
        const std::uint32_t e2 = 0x1000, slot = 0x3004, value = 0x3010;
        c.put(e2, {0xdd, 0x05, 0, 0, 0, 0, 0xc3});
        c.put_address(e2 + 2, value);
        c.put_address(slot, e2);
        c.put(value, {0, 0, 0, 0, 0, 0x80, 0x46, 0x40});
        c.sections = {{".CRT$XCU", body({0, 0, 0, 0}), data_flags, {{0, 1, dir32}}},
                      {".text", body({0xdd, 0x05, 0, 0, 0, 0, 0xc3}), text_flags, {{2, 2, dir32}}}};
        c.symbols = {{"_$S3$S7", 0, 1, static_symbol}, {"_$E2", 0, 2, static_symbol, function_type}, {name, 0, 0, external}};
        c.project.contributions = {{"code", "unit", {}, Rva{0x1000}, 0x100, SectionKind::Code, 1},
                                   {"data", "unit", {}, Rva{0x3000}, 4, SectionKind::Data, 1},
                                   {"slots", "unit", {}, Rva{slot}, 4, SectionKind::Data, 1},
                                   {"rest", "unit", {}, Rva{0x3008}, 0xf8, SectionKind::Data, 1}};
        c.project.symbols.push_back({"real", "__real@4046800000000000", {}, "rest", Rva{value}, SymbolBinding::External,
                                     SymbolKind::Data, 8});
        c.cuts = {{slot, slot + 4, ".CRT$XCU"}};
        const auto report = c.report(true);
        const auto& initializer = row(report, "_$E2");
        const bool same = std::string_view(name) == "__real@4046800000000000";
        need((initializer.at("strict_percent") == 100) == same,
             same ? "The value the original reads is the value the rebuilt names" : "Another value is a difference",
             &initializer);
    }
}
void slots_in_a_logical_crt_section_place_their_initializers(const fs::path& directory)
{
    Case c(directory);
    const std::uint32_t e2 = 0x1000, slot = 0x3004, value = 0x3010;
    c.put(e2, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(e2 + 1, value);
    c.put_address(slot, e2);
    c.put(value, {9, 8, 7, 6});
    c.sections = {{".CRT$XCU", body({0, 0, 0, 0}), data_flags, {{0, 1, dir32}}},
                  {".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 2, dir32}}},
                  {".rdata", body({9, 8, 7, 6}), rdata_flags, {}}};
    c.symbols = {{"_$S3$S7", 0, 1, static_symbol}, {"_$E2", 0, 2, static_symbol, function_type}, {"$T5", 0, 3, static_symbol}};
    c.project.contributions = {{"code", "unit", {}, Rva{0x1000}, 0x100, SectionKind::Code, 1},
                               {"data", "unit", {}, Rva{0x3000}, 4, SectionKind::Data, 1},
                               {"slots", "unit", {}, Rva{slot}, 4, SectionKind::Data, 1},
                               {"rest", "unit", {}, Rva{0x3008}, 0xf8, SectionKind::Data, 1}};
    c.cuts = {{slot, slot + 4, ".CRT$XCU"}};
    const auto report = c.report(true);
    const auto& initializer = row(report, "_$E2");
    need(initializer.at("state") == "consistent" && initializer.at("captured_target_rva") == e2,
         "A slot in a logical .CRT$XCU section places what it holds", &initializer);
    need(row(report, "$T5").at("state") == "bytes-match" && row(report, "$T5").at("captured_target_rva") == value,
         "An initializer's data follows from it", &row(report, "$T5"));
}

void numbered_code_keeps_its_name(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0xc3});
    c.sections = {{".text", body({0xc3}), text_flags, {}}};
    c.symbols = {{"_$E2", 0, 1, static_symbol, function_type}};
    c.project.symbols.push_back({"e", "_$E2", {}, "code", Rva{0x1000}, SymbolBinding::Local, SymbolKind::Function, 1});
    const auto report = c.report(true);
    need(row(report, "_$E2").at("symbol_id") == "e" && row(report, "_$E2").at("pairing_rule") == "exact" &&
             report.at("summary").at("measured").at("functions") == 1,
         "Function counts depend on numbered code keeping its pairing", &report.at("summary"));
}

void a_conflict_is_reported_and_passes_nothing_on(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put_address(0x1006, 0x3040);
    c.put_address(0x3020, 0x3060);
    c.put_address(0x3040, 0x3060);
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}, {6, 1, dir32}}},
                  {".rdata", body({0, 0, 0, 0, 7, 7, 7, 7}), rdata_flags, {{0, 2, dir32}}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}, {"$T2", 4, 2, static_symbol}};
    c.map_function("_f", 0x1000, 11);
    const auto report = c.report();
    const auto& conflict = row(report, "$T1");
    need(conflict.at("state") == "conflict" && conflict.at("linked").at("addresses").size() == 2 &&
             conflict.at("linked").at("addresses").at(0).at("rva") == 0x3020 && !conflict.contains("strict_percent"),
         "Two addresses should be reported, not picked from", &conflict);
    need(row(report, "$T2").at("state") == "numbered", "Nothing goes on through a conflict", &row(report, "$T2"));
    need(report.at("summary").at("conflict") == 1, "Conflicts are counted", &report.at("summary"));
}

void links_withdraw_and_do_not_depend_on_order()
{
    // 0 -> 1 -> 2, then 3 gives 1 a second address, so 2 loses its link. 2's second source, through 1, goes too.
    const auto derive = [](std::size_t node, std::uint32_t) {
        std::vector<d::LinkEdge> out;
        if (node == 0) out.push_back({1, 0x1100, {"zero", 0, 0}});
        if (node == 1) out.push_back({2, 0x1200, {"one", 0, 1}});
        return out;
    };
    const std::vector<d::LinkEdge> seeds{{0, 0x1000, {"root", 0, {}}}, {1, 0x1101, {"other", 0, {}}}};
    const auto solved = d::solve_links(3, seeds, derive);
    need(solved[1].conflict && solved[1].addresses.size() == 2 && solved[2].addresses.empty(), "A link through a conflict is withdrawn");
    auto reversed = seeds;
    std::ranges::reverse(reversed);
    const auto other = d::solve_links(3, reversed, derive);
    need(other[1].conflict == solved[1].conflict && other[2].addresses == solved[2].addresses && other[1].addresses == solved[1].addresses,
         "Seed order should change nothing");
    // A link that lives only through something withdrawn doesn't make a conflict of its own count twice.
    const auto cycle = d::solve_links(2, std::vector<d::LinkEdge>{{0, 0x10, {"root", 0, {}}}}, [](std::size_t node, std::uint32_t) {
        std::vector<d::LinkEdge> out;
        out.push_back({node ? 0u : 1u, node ? 0x10u : 0x20u, {"cycle", 0, node}});
        return out;
    });
    need(!cycle[0].conflict && !cycle[1].conflict && cycle[0].addresses.at(0x10).size() == 2, "A cycle that agrees is fine");
}

void extents_come_from_what_states_them(const fs::path& directory)
{
    need(d::pooled_string_bytes("??_C@_0BB@ABCD@text?$AA@") == 17u, "A pooled string's name states its bytes");
    need(d::pooled_string_bytes("??_C@_05ABCD@text?$AA@") == 6u, "A single digit is one more than it reads");
    need(d::pooled_string_bytes("??_C@_1BC@ABCD@?$AAt?$AA@") == 18u, "A wide string's is in bytes too");
    need(!d::pooled_string_bytes("?other@@3HA"), "Other names state nothing");
    need(d::bare_numbered_name("$T1") && d::bare_numbered_name("_$S3$S7") && !d::bare_numbered_name("_x$S7"), "Only bare numbers say nothing");
    need(d::bare_numbered_name("_?$S3@?1??f@@YAXXZ@4EA") && !d::bare_numbered_name("?x@?1??f@@YAXXZ@4HA") &&
             d::same_numbered_scope("_?$S3@?1??f@@YAXXZ@4EA", "?$S9@?2??f@@YAXXZ@4EA") &&
             !d::same_numbered_scope("_?$S3@?1??f@@YAXXZ@4EA", "_?$S3@?1??g@@YAXXZ@4EA") &&
             !d::same_numbered_scope("_?$S3@?1??f@@YAXXZ@4EA", "$T3") && d::same_numbered_scope("$T3", "$SG4"),
         "A static guard's number says nothing, and its function must agree");

    Case c(directory);
    // "ab" and padding up to the next string, an empty string, and a pooled string with a tail past what its name says.
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put_address(0x1006, 0x3030);
    c.put_address(0x100b, 0x3040);
    c.put(0x3020, {'a', 'b', 0, 0, 'c', 0, 0, 0});
    c.put(0x3030, {0, 0, 0, 0, 'x', 0, 0, 0});
    c.put(0x3040, {'a', 'b', 0, 0x77});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}, {6, 3, dir32}, {11, 4, dir32}}},
                  {".data", body({'a', 'b', 0, 0, 'c', 0, 0, 0}), data_flags, {}},
                  {".rdata", body({0, 0, 0, 0}), rdata_flags, {}},
                  {".rdata", body({'a', 'b', 0, 0x44}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$SG1", 0, 2, static_symbol}, {"$SG2", 4, 2, static_symbol},
                 {"$SG3", 0, 3, static_symbol}, {"??_C@_02ABCD@ab?$AA@", 0, 4, external}};
    c.map_function("_f", 0x1000, 16);
    const auto report = c.report();
    need(row(report, "$SG1").at("base_bytes") == 3 && row(report, "$SG1").at("state") == "bytes-match",
         "A string ends at its terminator, not at the next symbol", &row(report, "$SG1"));
    need(row(report, "$SG3").at("state") == "address-only" && !row(report, "$SG3").contains("strict_percent"),
         "An empty string compares nothing", &row(report, "$SG3"));
    need(row(report, "??_C@_02ABCD@ab?$AA@").at("base_bytes") == 3 && row(report, "??_C@_02ABCD@ab?$AA@").at("state") == "bytes-match",
         "A pooled string's length is in its name", &row(report, "??_C@_02ABCD@ab?$AA@"));
}

// A static guard as VC6 spells it in an object: a number the object counts, then the function it belongs to.
std::string guard(unsigned number, std::string_view function = "f")
{
    return "_?$S" + std::to_string(number) + "@?1??" + std::string(function) + "@@YAXXZ@4EA";
}
// A function that sets its guards: `mov byte ptr [guard], 1` for each one, then `ret`.
struct GuardSetter {
    std::uint32_t rva = 0;
    std::vector<std::uint32_t> original; // Where the original's instructions point.
    std::vector<std::uint32_t> rebuilt;  // The object's symbol each rebuilt instruction points to.
    std::uint32_t size() const { return static_cast<std::uint32_t>(7 * original.size() + 1); }
};
// Functions in a `.text` section of their own each, and the guards in one `.data` section, 4 bytes apart. A guard's
// rebuilt symbol index is its place in `guards` plus the number of functions.
void guard_case(Case& c, const std::vector<std::pair<std::string, GuardSetter>>& functions, const std::vector<std::string>& guards)
{
    c.sections.clear();
    c.symbols.clear();
    for (const auto& [name, setter] : functions) {
        Bytes code;
        std::vector<std::array<std::uint32_t, 3>> fields;
        for (std::size_t n = 0; n < setter.original.size(); ++n) {
            for (const auto value : {0xc6u, 0x05u, 0u, 0u, 0u, 0u, 1u}) code.u(value, 1);
            c.put(setter.rva + 7 * static_cast<std::uint32_t>(n), {0xc6, 0x05, 0, 0, 0, 0, 1});
            c.put_address(setter.rva + 7 * static_cast<std::uint32_t>(n) + 2, setter.original[n]);
            c.put(setter.original[n], {0, 0, 0, 0});
            fields.push_back({static_cast<std::uint32_t>(7 * n + 2), setter.rebuilt[n], dir32});
        }
        code.u(0xc3, 1);
        c.put(setter.rva + 7 * static_cast<std::uint32_t>(setter.original.size()), {0xc3});
        c.sections.push_back({".text", std::move(code), text_flags, std::move(fields)});
        const auto mangled = "?" + name + "@@YAXXZ";
        c.symbols.push_back({mangled, 0, static_cast<std::int16_t>(c.sections.size()), external, function_type});
        c.project.symbols.push_back({name, mangled, {}, "code", Rva{setter.rva}, SymbolBinding::External, SymbolKind::Function, setter.size()});
    }
    Bytes data;
    data.u(0, static_cast<unsigned>(4 * guards.size()));
    c.sections.push_back({".data", std::move(data), data_flags, {}});
    for (std::size_t n = 0; n < guards.size(); ++n)
        c.symbols.push_back({guards[n], static_cast<std::uint32_t>(4 * n), static_cast<std::int16_t>(c.sections.size()), static_symbol});
}
// The mapping's guard at `rva`, and the field of each instruction that points to it, as a relocation table records it.
void map_guard(Case& c, const char* id, const std::string& name, std::uint32_t rva, std::initializer_list<std::uint32_t> fields)
{
    c.map_data(id, name.c_str(), rva, 4);
    for (const auto field : fields)
        c.project.references.push_back({std::string(id) + "-" + std::to_string(field), "code", Rva{field}, RelocationKind::Dir32, id, 0, Rva{rva}});
    c.image_references = true;
}
// The unit report's row for a mapped symbol, or a rebuilt-only row with that name.
const Json& guard_row(const Json& report, std::string_view name, bool rebuilt_only = false)
{
    for (const auto& item : report.at("symbols"))
        if (item.value("name", std::string{}) == name && (item.value("state", std::string{}) == "base-only") == rebuilt_only) return item;
    throw std::runtime_error("Missing unit row " + std::string(name) + "\n" + report.at("symbols").dump(1));
}

// The function's first guard is numbered 161 in the original and 162 in the rebuilt object, its second 162 and 163. The
// original's 162 is the second guard, and the rebuilt 162 the first: the same number is not the same guard.
void static_guards_pair_by_links_not_by_number(const fs::path& directory)
{
    Case c(directory);
    guard_case(c, {{"f", {0x1000, {0x3020, 0x3024}, {1, 2}}}}, {guard(162), guard(163)});
    map_guard(c, "s161", guard(161), 0x3020, {0x1002});
    map_guard(c, "s162", guard(162), 0x3024, {0x1009});
    const auto report = c.report(true);
    const auto& first = row(report, guard(162)), &second = row(report, guard(163));
    need(first.at("pairing_rule") == "link" && first.at("symbol_id") == "s161" && first.at("captured_target_rva") == 0x3020 &&
             first.at("state") == "matched",
         "The rebuilt first guard pairs the original's first guard, whatever its number", &first);
    need(second.at("pairing_rule") == "link" && second.at("symbol_id") == "s162" && second.at("captured_target_rva") == 0x3024,
         "The rebuilt second guard pairs the original's second guard", &second);
    need(row(report, "?f@@YAXXZ").at("strict_percent") == 100, "The function's references pair its guards one to one",
         &row(report, "?f@@YAXXZ"));
    const auto unit = c.unit_report();
    need(guard_row(unit, guard(161)).at("pairing_rule") == "link" && guard_row(unit, guard(161)).at("base_name") == guard(162) &&
             guard_row(unit, guard(162)).at("pairing_rule") == "link" && guard_row(unit, guard(162)).at("base_name") == guard(163),
         "A unit report pairs the guards by links too", &unit.at("symbols"));
    need(guard_row(unit, "?f@@YAXXZ").at("strict_percent") == 100, "A unit report reads the function's guards as the same",
         &guard_row(unit, "?f@@YAXXZ"));
}

// The rebuilt object numbers the only guard 164, the original 161.
void a_renumbered_static_guard_pairs_by_links(const fs::path& directory)
{
    Case c(directory);
    guard_case(c, {{"f", {0x1000, {0x3020}, {1}}}}, {guard(164)});
    map_guard(c, "s161", guard(161), 0x3020, {0x1002});
    const auto report = c.report(true);
    const auto& rebuilt = row(report, guard(164));
    need(rebuilt.at("pairing_rule") == "link" && rebuilt.at("symbol_id") == "s161" && rebuilt.at("state") == "matched",
         "A renumbered guard pairs the guard its function refers to", &rebuilt);
    need(row(report, "?f@@YAXXZ").at("strict_percent") == 100, "Another number for the same guard is no difference",
         &row(report, "?f@@YAXXZ"));
    const auto unit = c.unit_report();
    need(guard_row(unit, guard(161)).at("base_name") == guard(164) && guard_row(unit, guard(161)).at("strict_percent") == 100,
         "A unit report pairs the renumbered guard", &unit.at("symbols"));
    need(guard_row(unit, "?f@@YAXXZ").at("strict_percent") == 100, "A unit report reads the function as the same",
         &guard_row(unit, "?f@@YAXXZ"));
}

// Two functions with a guard each. A guard pairs only a guard of its own function, even where links lead elsewhere.
void static_guards_stay_in_their_function(const fs::path& directory)
{
    for (const bool swapped : {false, true}) {
        Case c(directory / (swapped ? "swapped" : "own"));
        guard_case(c, {{"f", {0x1000, {0x3020}, {2}}}, {"g", {0x1010, {0x3024}, {3}}}}, {guard(1, "f"), guard(2, "g")});
        // Swapped, the mapping gives each address the other function's guard.
        map_guard(c, "f5", guard(5, "f"), swapped ? 0x3024 : 0x3020, {swapped ? 0x1012u : 0x1002u});
        map_guard(c, "g6", guard(6, "g"), swapped ? 0x3020 : 0x3024, {swapped ? 0x1002u : 0x1012u});
        const auto report = c.report(true);
        const auto& f = row(report, guard(1, "f")), &g = row(report, guard(2, "g"));
        if (!swapped) {
            need(f.at("symbol_id") == "f5" && g.at("symbol_id") == "g6" && f.at("pairing_rule") == "link",
                 "Each function's guard pairs its own", &report.at("symbols"));
            need(row(report, "?g@@YAXXZ").at("strict_percent") == 100, "Each function reads its own guard", &report.at("symbols"));
            continue;
        }
        need(f.at("state") == "numbered" && g.at("state") == "numbered" && f.at("symbol_id").is_null() && g.at("symbol_id").is_null(),
             "A link to another function's guard pairs nothing", &report.at("symbols"));
        need(row(report, "?f@@YAXXZ").at("strict_percent") < 100 && row(report, "?g@@YAXXZ").at("strict_percent") < 100,
             "A reference to another function's guard differs", &report.at("symbols"));
        const auto unit = c.unit_report();
        need(guard_row(unit, guard(5, "f")).at("state") == "target-only" && guard_row(unit, guard(6, "g")).at("state") == "target-only" &&
                 !guard_row(unit, guard(5, "f")).contains("base_name"),
             "A unit report pairs no guard with another function's", &unit.at("symbols"));
        need(guard_row(unit, guard(1, "f"), true).at("state") == "base-only", "The rebuilt guard stays on its own side", &unit.at("symbols"));
    }
}

// The rebuilt instruction is another encoding, so nothing links the guard. The mapping has the same number: no pair.
void a_static_guard_links_cannot_place_stays_unpaired(const fs::path& directory)
{
    Case c(directory);
    guard_case(c, {{"f", {0x1000, {0x3020}, {1}}}}, {guard(161)});
    // `mov [guard], al` in the rebuilt object.
    c.sections[0].data = body({0xa2, 0, 0, 0, 0, 0x90, 0x90, 0xc3});
    c.sections[0].relocations = {{1, 1, dir32}};
    map_guard(c, "s161", guard(161), 0x3020, {0x1002});
    const auto report = c.report(true);
    const auto& rebuilt = row(report, guard(161));
    need(rebuilt.at("state") == "numbered" && rebuilt.at("symbol_id").is_null() && rebuilt.at("same_name_rva") == 0x3020,
         "The same number alone pairs nothing", &rebuilt);
    const auto unit = c.unit_report();
    const auto& original = guard_row(unit, guard(161));
    need(original.at("state") == "target-only" && !original.contains("base_name") && original.at("diagnostics").size() == 1,
         "A unit report does not pair a guard by its number", &original);
    need(guard_row(unit, guard(161), true).at("state") == "base-only", "The rebuilt guard stays on its own side", &unit.at("symbols"));
}

// A static local, then a guard in a section aligned to 8. The 4 bytes between them are that alignment. The guard pairs
// by links, and the layout still reads its section's alignment, so the local's size is settled and there is no hole.
void a_link_paired_neighbour_places_the_row_before_it(const fs::path& directory)
{
    Case c(directory);
    guard_case(c, {{"f", {0x1000, {0x3028}, {1}}}}, {guard(162)});
    c.sections.back().flags = 0xc0400040;
    // The local is alone in a COMDAT section, which states its 4 bytes, as VC6 puts a static of an inline function.
    c.sections.push_back({".data", body({5, 0, 0, 0}), data_flags, {}});
    const std::string local = "?x@?1??f@@YAXXZ@4HA";
    const auto section = static_cast<std::int16_t>(c.sections.size());
    c.symbols.push_back({local, 0, section, external});
    c.symbols.push_back({".data", 0, section, static_symbol});
    c.finish = [section](std::vector<std::byte> bytes) { return comdat_section(std::move(bytes), static_cast<unsigned>(section)); };
    c.put(0x3020, {5, 0, 0, 0, 0, 0, 0, 0});
    map_guard(c, "s161", guard(161), 0x3028, {0x1002});
    c.map_data("x", local.c_str(), 0x3020);
    const auto report = c.report(true);
    const auto& guarded = row(report, guard(162));
    need(guarded.at("pairing_rule") == "link" && guarded.at("symbol_id") == "s161" && !guarded.contains("layout_finding"),
         "The guard pairs by links and has no layout finding", &guarded);
    const auto& x = row(report, local);
    need(x.at("state") == "matched" && x.value("extent_settled_by_layout", false) && !x.contains("layout_finding"),
         "The guard's alignment explains the gap, so the local's size is settled", &x);
    need(report.at("summary").at("layout_findings") == 0, "No hole is reported", &report.at("summary"));
}

void a_number_pairs_nothing(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put(0x3020, {1, 2, 3, 4});
    c.put(0x3040, {9, 9, 9, 9});
    c.put(0x3050, {8, 8, 8, 8});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                  {".rdata", body({1, 2, 3, 4, 8, 8, 8, 8}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T43", 0, 2, static_symbol}, {"$T44", 4, 2, static_symbol}};
    c.map_function("_f", 0x1000, 6);
    // The mapping has both numbers somewhere else. Comparing there would differ for $T43 and match for $T44.
    c.map_data("t43", "$T43", 0x3040, 4);
    c.map_data("t44", "$T44", 0x3050, 4);
    const auto report = c.report(true);
    const auto& linked = row(report, "$T43");
    need(linked.at("state") == "bytes-match" && linked.at("captured_target_rva") == 0x3020 && linked.at("linked").at("same_name_rva") == 0x3040 &&
             linked.at("symbol_id").is_null(),
         "A link decides where a number is, and names where the same number is mapped", &linked);
    const auto& unlinked = row(report, "$T44");
    need(unlinked.at("state") == "numbered" && unlinked.at("same_name_rva") == 0x3050 && !unlinked.contains("strict_percent"),
         "A number alone compares nothing", &unlinked);
}

void shared_addresses_show_on_both(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put_address(0x1006, 0x3020);
    c.put(0x3020, {'a', 'b', 'c', 0});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}, {6, 2, dir32}}},
                  {".rdata", body({'a', 'b', 'c', 0}), rdata_flags, {}},
                  {".rdata", body({'a', 'b', 'c', 0}), rdata_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$SG1", 0, 2, static_symbol}, {"$SG2", 0, 3, static_symbol}};
    c.map_function("_f", 0x1000, 11);
    const auto report = c.report();
    need(row(report, "$SG1").at("state") == "bytes-match" && row(report, "$SG2").at("state") == "bytes-match" &&
             row(report, "$SG1").at("linked").at("shared_with").at(0) == "$SG2" && row(report, "$SG2").at("linked").at("shared_with").at(0) == "$SG1",
         "Merged strings both compare, and neither is a finding", &report.at("summary"));
}

void a_pointer_with_a_second_source_is_checked(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3020);
    c.put_address(0x1006, 0x3030);
    c.put_address(0x3020, 0x3030);
    c.put(0x3030, {5, 6, 7, 8});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}, {6, 2, dir32}}},
                  {".rdata", body({0, 0, 0, 0, 5, 6, 7, 8}), rdata_flags, {{0, 2, dir32}}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$T1", 0, 2, static_symbol}, {"$T2", 4, 2, static_symbol}};
    c.map_function("_f", 0x1000, 11);
    auto report = c.report();
    need(row(report, "$T1").at("state") == "bytes-match" && row(report, "$T2").at("linked").at("references") == 2,
         "Two sources agreeing make a pointer checked", &row(report, "$T1"));
    // The function now says $T2 is elsewhere: $T2 conflicts, and the field can't be checked against it.
    c.put_address(0x3020, 0x3034);
    report = c.report();
    need(row(report, "$T2").at("state") == "conflict" && row(report, "$T2").at("linked").at("addresses").size() == 2,
         "Two sources that disagree are a conflict", &row(report, "$T2"));
    need(row(report, "$T1").at("state") == "consistent", "A pointer to a conflict proves nothing", &row(report, "$T1"));
}
// A link takes your object's guessed size as the mapping's only when the original records its size. Two guesses
// that agree confirm nothing, with bytes or without.
void a_link_settles_a_guessed_size_only_against_a_recorded_one()
{
    const auto symbol = [](std::string name, d::Storage storage, std::vector<unsigned> bytes, std::uint64_t size,
                           d::ExtentSource source) {
        d::SymbolInput input;
        input.name = std::move(name);
        input.storage = storage;
        for (const auto b : bytes) input.bytes.push_back(std::byte(b));
        input.size = size;
        input.extent_source = source;
        return input;
    };
    const auto text = std::vector<unsigned>{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0};
    // A string read to the next mapped name against your object's string read to its next symbol.
    auto original = symbol("$SG10", d::Storage::Data, text, 8, d::ExtentSource::Inferred);
    auto object = symbol("$SG20", d::Storage::Data, text, 8, d::ExtentSource::Inferred);
    d::settle_linked_extent(original, object);
    need(object.extent_source == d::ExtentSource::Inferred, "A guessed original size settled your object's guess");
    auto result = d::compare(original, object);
    need(!result.extent_confirmed && result.data_statistics && result.data_statistics->state != d::DataState::Exact,
         "Two guessed data sizes linked by a reference read exact");
    // Uninitialized data has no bytes: only the two guesses could agree.
    original = symbol("$S5", d::Storage::Bss, {}, 4, d::ExtentSource::Inferred);
    object = symbol("$S7", d::Storage::Bss, {}, 4, d::ExtentSource::Inferred);
    d::settle_linked_extent(original, object);
    need(object.extent_source == d::ExtentSource::Inferred, "A guessed reserved size settled your object's guess");
    result = d::compare(original, object);
    need(!result.extent_confirmed && (!result.data_statistics || result.data_statistics->state != d::DataState::Exact),
         "Two guessed reserved sizes linked by a reference read exact");
    // A size the mapping records still settles your object's guess of the same length.
    original = symbol("$SG10", d::Storage::Data, text, 8, d::ExtentSource::Mapping);
    object = symbol("$SG20", d::Storage::Data, text, 8, d::ExtentSource::Inferred);
    d::settle_linked_extent(original, object);
    need(object.extent_source == d::ExtentSource::Mapping, "A recorded original size did not settle your object's guess");
    need(d::compare(original, object).extent_confirmed, "A settled size was not confirmed");
    // A guess of another length stays a guess.
    object = symbol("$SG20", d::Storage::Data, {0x61, 0x62, 0x63, 0}, 4, d::ExtentSource::Inferred);
    d::settle_linked_extent(original, object);
    need(object.extent_source == d::ExtentSource::Inferred, "A guess of another length was settled");
}

Case matching_unknown_string(const fs::path& directory)
{
    Case c(directory);
    c.put(0x1000, {0x68, 0, 0, 0, 0, 0xc3});
    c.put_address(0x1001, 0x3010);
    c.put(0x3010, {'a', 'b', 0});
    c.sections = {{".text", body({0x68, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                  {".data", body({'a', 'b', 0}), data_flags, {}}};
    c.symbols = {{"_f", 0, 1, external, function_type}, {"$SG1", 0, 2, static_symbol}, {".data", 0, 2, static_symbol}};
    c.finish = [](auto bytes) { return comdat_section(std::move(bytes), 2); };
    c.map_function("_f", 0x1000, 6);
    c.map_data("text", "$SG70", 0x3010);
    c.project.references.push_back({"f-text", "code", Rva{0x1001}, RelocationKind::Dir32, "text", 0, Rva{0x3010}});
    return c;
}
void record_unknown_part_owner(Case& c)
{
    c.project.schema_version = 3;
    c.project.required_features["generated-symbol-roles"] = 1;
    c.project.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"},
                                      {{"roles", "Synthetic roles", std::string(64, 'a'), "1"}}});
    c.project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",
                                      {"id", "kind", "entity", "source", "record", "detail"},
                                      {{"part-role", "generated-role-v1", "text", "roles", "1",
                                        R"({"version":1,"role":"eh-data","owner":"_f"})"}}});
}
Json captured_unknown_string(bool section_differs, bool with_owner)
{
    d::report_detail::Capture capture("synthetic", 0x400000, nullptr, nullptr);
    ComparisonUnit unit; unit.id = unit.module_id = "unit";
    d::SymbolInput function; function.name = "_f"; function.storage = d::Storage::Code;
    function.bytes = {std::byte{0xc3}}; function.size = 1; function.address = 0x401000;
    function.extent_source = d::ExtentSource::FunctionAuxiliary;
    auto owner = capture.initial(unit, "_f", "_f", "_f", {}, {}, d::ReportKind::Code);
    capture.measured(owner, function, function, d::compare(function, function)); capture.append(std::move(owner));
    d::SymbolInput original; original.name = "$SG70"; original.storage = d::Storage::Data;
    original.bytes = {std::byte{'a'}, std::byte{'b'}, std::byte{0}}; original.size = 3;
    original.address = 0x403010; original.extent_source = d::ExtentSource::FromObject;
    auto object = original; object.name = "$SG1"; object.extent_source = d::ExtentSource::CoffDataAllocation;
    if (section_differs) object.storage = d::Storage::ReadOnlyData;
    auto child = capture.initial(unit, "text", "text", "$SG70", {}, {}, d::ReportKind::Data);
    capture.measured(child, original, object, d::compare(original, object)); capture.append(std::move(child));
    GeneratedRoles roles;
    if (with_owner) roles.roles.emplace("text", GeneratedRoleRecord{"part-role", "text", "_f", GeneratedRole::EhData});
    const auto progress = d::report_detail::owner_progress(std::span<const d::report_detail::Entry>(capture.entries), roles, nullptr);
    const auto summary = capture.summarize();
    return {{"schema_version", d::unit_report_version}, {"symbols", summary.records},
            {"summary", d::report_detail::totals_json(summary.totals)},
            {"progress", {{"fully_matched_symbols", progress.matched_symbols}, {"generated_with_owner", progress.generated_with_owner}}}};
}
void matching_unknown_string_check(const fs::path& directory, unsigned check)
{
    auto c = matching_unknown_string(directory);
    if (check == 2 || check == 4) record_unknown_part_owner(c);
    if (check == 4) { c.sections[1].name = ".rdata"; c.sections[1].flags = rdata_flags; }
    if (check < 3 || check == 4) {
        const auto report = captured_unknown_string(check == 4, check == 2 || check == 4);
        if (check == 4)
            need(row(report, "$SG70").at("state") != "bytes-match" && report.at("progress").at("fully_matched_symbols") == 0,
                 "A section-differs child must prevent an exact owner", &report);
        if (check == 0) need(report.at("schema_version") == 5, "A unit report must declare the new state schema", &report);
        if (check == 0)
            need(row(report, "$SG70").at("state") == "bytes-match", "The unit report should say bytes match", &report);
        if (check == 1)
            need(report.at("summary").at("states").value("bytes-match", 0) == 1 &&
                     report.at("summary").at("states").at("exact") == 1,
                 "Bytes match should have its own count, outside Exact", &report.at("summary"));
        if (check == 2)
            need(row(report, "$SG70").at("state") == "bytes-match" && report.at("progress").at("fully_matched_symbols") == 1 &&
                     report.at("progress").at("generated_with_owner") == 1,
                 "Matching data with unknown size should not stop its owner function counting as exact", &report);
    } else {
        const auto report = c.report();
        need(row(report, "$SG1").at("state") == "bytes-match" && row(report, "$SG1").at("effective_state") == "bytes-match",
             "The workspace should say bytes match on both scores", &report);
        const auto& counts = report.at("summary");
        need(counts.at("paired").get<unsigned>() == counts.at("matched").get<unsigned>() + counts.at("differing").get<unsigned>() +
                 counts.at("incomplete").get<unsigned>() + counts.at("extent_unconfirmed").get<unsigned>() +
                 counts.at("placement_only").get<unsigned>() + counts.value("bytes_match", 0u),
             "Paired categories must add up", &counts);
        need(report.at("summary").value("bytes_match", 0) == 1 &&
                 report.at("summary").at("numbered_links").value("bytes_match", 0) == 1,
             "The workspace should count bytes match on its own line", &report.at("summary"));
    }
}
} // namespace

int main(int argc, char** argv)
{
    if (argc == 3 && std::string_view(argv[1]) == "--emit-bytes-match-fixture") {
        auto c = matching_unknown_string(fs::absolute(argv[2]));
        record_unknown_part_owner(c);
        const auto report = c.unit_report();
        testing::PdbDiffFixture::write(c.directory / "original.exe", c.bytes);
        std::ofstream(c.directory / "report.json") << report.dump(2);
        return 0;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"selected_certificates_agree_with_full_reports_over_mixed_graphs", [] { ::diffzilla::test::TempDir root; selected_certificates_agree_with_full_reports_over_mixed_graphs(root.path()); }},
        {"selected_link_scans_past_stored_referrer_in_another_object", [] { ::diffzilla::test::TempDir root; selected_link_scans_past_stored_referrer_in_another_object(root.path()); }},
        {"selected_links_keep_raw_incoming_conflicts_and_numbered_chains", [] { ::diffzilla::test::TempDir root; selected_links_keep_raw_incoming_conflicts_and_numbered_chains(root.path()); }},
        {"mixed_pass_keeps_owned_label_order", [] { ::diffzilla::test::TempDir root; exception_tables_through_a_stub(root.path(), true); }},
        {"missing_owned_outcome_keeps_owned_order", [] {
            d::NumberedOutcome a, b, free;
            a.input = b.input = free.input = 0;
            a.symbol = 1; a.name = "a";
            b.symbol = 2; b.name = "b";
            free.symbol = 3; free.name = "free"; free.no_module = true;
            const auto merged = d::combine_numbered_outcomes({b, free}, {a, b}, {});
            need(merged.size() == 3 && merged[0].name == "a" && merged[1].name == "b" && merged[2].name == "free",
                 "Missing owned outcomes must not be appended after later owned outcomes");
        }},
        {"section_differs_child_prevents_exact_owner", [] { ::diffzilla::test::TempDir root; matching_unknown_string_check(root.path(), 4); }},
        {"bytes_match_in_unit_report", [] { ::diffzilla::test::TempDir root; matching_unknown_string_check(root.path(), 0); }},
        {"bytes_match_counts", [] { ::diffzilla::test::TempDir root; matching_unknown_string_check(root.path(), 1); }},
        {"bytes_match_keeps_its_function_exact", [] { ::diffzilla::test::TempDir root; matching_unknown_string_check(root.path(), 2); }},
        {"bytes_match_in_workspace", [] { ::diffzilla::test::TempDir root; matching_unknown_string_check(root.path(), 3); }},
        {"whole_definition_through_a_reference", [] { ::diffzilla::test::TempDir root; whole_definition_through_a_reference(root.path() / "whole"); }},
        {"a_size_taken_from_your_object_is_not_exact", [] { ::diffzilla::test::TempDir root; a_size_taken_from_your_object_is_not_exact(root.path() / "borrowed"); }},
        {"a_next_name_or_allocation_end_is_no_end", [] { ::diffzilla::test::TempDir root; a_next_name_or_allocation_end_is_no_end(root.path() / "bound"); }},
        {"an_owned_numbered_definition_reads_as_before", [] { ::diffzilla::test::TempDir root; an_owned_numbered_definition_reads_as_before(root.path() / "owned"); }},
        {"co_located_sizes_that_disagree_confirm_nothing", [] { ::diffzilla::test::TempDir root; co_located_sizes_that_disagree_confirm_nothing(root.path() / "sizes"); }},
        {"coverage_follows_the_original_size", [] { ::diffzilla::test::TempDir root; coverage_follows_the_original_size(root.path() / "coverage"); }},
        {"the_same_load_at_a_different_offset", [] { ::diffzilla::test::TempDir root; the_same_load_at_a_different_offset(root.path() / "forms"); }},
        {"a_weak_row_gives_no_link", [] { ::diffzilla::test::TempDir root; a_weak_row_gives_no_link(root.path() / "weak"); }},
        {"data_links_stop_at_a_difference", [] { ::diffzilla::test::TempDir root; data_links_stop_at_a_difference(root.path() / "data"); }},
        {"exception_tables_through_a_stub", [] { ::diffzilla::test::TempDir root; exception_tables_through_a_stub(root.path() / "stub"); }},
        {"static_initializers_start_from_their_slots", [] { ::diffzilla::test::TempDir root; static_initializers_start_from_their_slots(root.path() / "slots"); }},
        {"slots_in_a_logical_crt_section_place_their_initializers", [] { ::diffzilla::test::TempDir root; slots_in_a_logical_crt_section_place_their_initializers(root.path() / "logical-slots"); }},
        {"a_linked_field_naming_a_value_holds_that_value", [] { ::diffzilla::test::TempDir root; a_linked_field_naming_a_value_holds_that_value(root.path() / "linked-value"); }},
        {"numbered_code_keeps_its_name", [] { ::diffzilla::test::TempDir root; numbered_code_keeps_its_name(root.path() / "code"); }},
        {"a_conflict_is_reported_and_passes_nothing_on", [] { ::diffzilla::test::TempDir root; a_conflict_is_reported_and_passes_nothing_on(root.path() / "conflict"); }},
        {"links_withdraw_and_do_not_depend_on_order", links_withdraw_and_do_not_depend_on_order},
        {"extents_come_from_what_states_them", [] { ::diffzilla::test::TempDir root; extents_come_from_what_states_them(root.path() / "extent"); }},
        {"a_number_pairs_nothing", [] { ::diffzilla::test::TempDir root; a_number_pairs_nothing(root.path() / "number"); }},
        {"static_guards_pair_by_links_not_by_number", [] { ::diffzilla::test::TempDir root; static_guards_pair_by_links_not_by_number(root.path() / "guards"); }},
        {"a_renumbered_static_guard_pairs_by_links", [] { ::diffzilla::test::TempDir root; a_renumbered_static_guard_pairs_by_links(root.path() / "guard-renumbered"); }},
        {"static_guards_stay_in_their_function", [] { ::diffzilla::test::TempDir root; static_guards_stay_in_their_function(root.path() / "guard-scope"); }},
        {"a_static_guard_links_cannot_place_stays_unpaired", [] { ::diffzilla::test::TempDir root; a_static_guard_links_cannot_place_stays_unpaired(root.path() / "guard-no-link"); }},
        {"a_link_paired_neighbour_places_the_row_before_it", [] { ::diffzilla::test::TempDir root; a_link_paired_neighbour_places_the_row_before_it(root.path() / "guard-layout"); }},
        {"shared_addresses_show_on_both", [] { ::diffzilla::test::TempDir root; shared_addresses_show_on_both(root.path() / "shared"); }},
        {"a_pointer_with_a_second_source_is_checked", [] { ::diffzilla::test::TempDir root; a_pointer_with_a_second_source_is_checked(root.path() / "second"); }},
        {"a_unit_report_pairs_numbers_by_what_refers_to_them", [] { ::diffzilla::test::TempDir root; a_unit_report_pairs_numbers_by_what_refers_to_them(root.path() / "unit-frame"); }},
        {"a_linked_string_stops_at_its_terminator", [] { ::diffzilla::test::TempDir root; a_linked_string_stops_at_its_terminator(root.path() / "unit-string"); }},
        {"padding_after_data_is_left_out_of_its_score", [] { ::diffzilla::test::TempDir root; padding_after_data_is_left_out_of_its_score(root.path() / "unit-padding"); }},
        {"a_number_that_came_up_again_is_not_that_definition", [] { ::diffzilla::test::TempDir root; a_number_that_came_up_again_is_not_that_definition(root.path() / "unit-repeat"); }},
        {"a_number_with_no_link_stays_unpaired", [] { ::diffzilla::test::TempDir root; a_number_with_no_link_stays_unpaired(root.path() / "unit-unpaired"); }},
        {"a_link_says_where_a_rebuilt_definition_went", [] { ::diffzilla::test::TempDir root; a_link_says_where_a_rebuilt_definition_went(root.path() / "unit-where"); }},
        {"numbered_code_keeps_its_name_in_a_unit_report", [] { ::diffzilla::test::TempDir root; numbered_code_keeps_its_name_in_a_unit_report(root.path() / "unit-code"); }},
        {"renumbered_initializer_helpers_pair_by_use_site", [] { ::diffzilla::test::TempDir root; renumbered_initializer_helpers_pair_by_use_site(root.path() / "unit-helpers"); }},
        {"a_use_site_link_that_conflicts_is_not_counted_as_paired", [] { ::diffzilla::test::TempDir root; a_use_site_link_that_conflicts_is_not_counted_as_paired(root.path() / "unit-conflict"); }},
        {"a_name_links_contradict_is_refused", [] { ::diffzilla::test::TempDir root; a_name_links_contradict_is_refused(root.path() / "unit-refused"); }},
        {"slot_targets_by_name_are_counted_by_cause", [] { ::diffzilla::test::TempDir root; slot_targets_by_name_are_counted_by_cause(root.path() / "unit-causes"); }},
        {"a_link_settles_a_guessed_size_only_against_a_recorded_one", a_link_settles_a_guessed_size_only_against_a_recorded_one},
    });
}
