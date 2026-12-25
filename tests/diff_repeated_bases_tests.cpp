// The value of an RTTI class hierarchy descriptor that VC6 sets or leaves out regardless of the class.
#include "diffzilla/coff.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_link_objects.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/diff_unified.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/seed.hpp"
#include "diff_image_mode.hpp"
#include "diff_link_project.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_linked_todo.hpp"
#include "diff_project.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_report_package.hpp"
#include "diff_report_project.hpp"
#include "json.hpp"
#include "synthetic_pe.hpp"
#include "test_case.hpp"

#include <fstream>
#include <map>

namespace
{
using namespace diffzilla;
using testing::put16;
using testing::put32;
using testing::put_text;
using testing::SyntheticPe;
using test::require;
namespace d = diffzilla::diff;
using Bytes = std::vector<std::byte>;
constexpr std::string_view record = "??_R3Child@@8", list = "??_R2Child@@8";
constexpr std::uint32_t at = 0x2100, base_address = 0x400000;

// A base class descriptor: the class, where the part is, and the attributes. The values are what VC6 writes.
struct Entry {
    unsigned type = 0;
    std::int32_t mdisp = 0, pdisp = -1, vdisp = 0;
    std::uint32_t attributes = 0;
};
using Entries = std::vector<Entry>;
// Class 1 is there twice, once, once as a virtual base that two bases share, and both ways.
const Entries repeated{{0}, {1, 0, -1, 0, 2}, {1, 8, -1, 0, 2}}, single{{0}, {1}, {2, 8}},
    shared{{0}, {1, 0, 4, 4, 16}, {1, 0, 4, 4, 16}}, mixed{{0}, {1, 0, 4, 4, 18}, {1, 8, -1, 0, 2}};
using Products = std::vector<std::pair<std::uint32_t, std::uint32_t>>; // Product numbers and object counts of a Rich header.

// A class hierarchy descriptor at 0, the list at 16, base class descriptors at 32 and, in an image, types at 128.
struct Class {
    std::uint32_t attributes = 1;
    Entries types = repeated;  // The class itself, then its base classes.
    bool vc6 = true;           // What the object says about its compiler.
    Products products{{0x0b, 7}};
    bool list_addend = false;  // The last entry of the list has a distance.
    bool cut = false;          // The object ends in the last base class descriptor.
    bool comdat = false;
    std::optional<std::uint32_t> count;
    bool without_list = false; // The list is not in the file.
    bool without_type = false; // The last base class descriptor leads nowhere.
    std::uint32_t signature = 0;

    Bytes image() const
    {
        SyntheticPe builder;
        builder.imports = false;
        builder.declare_table = false;
        auto out = builder.build();
        const auto put = [&](std::uint32_t offset, std::uint32_t value) { put32(out, SyntheticPe::at(at + offset), value); };
        put(0, signature);
        put(4, attributes);
        put(8, count.value_or(static_cast<std::uint32_t>(types.size())));
        put(12, without_list ? 0x10000000 : base_address + at + 16);
        for (std::uint32_t n = 0; n < types.size(); ++n) {
            put(16 + 4 * n, base_address + at + 32 + 24 * n);
            put(32 + 24 * n, without_type && n + 1 == types.size() ? 0 : base_address + at + 128 + 32 * types[n].type);
            const auto field = 32 + 24 * n;
            put(field + 8, static_cast<std::uint32_t>(types[n].mdisp));
            put(field + 12, static_cast<std::uint32_t>(types[n].pdisp));
            put(field + 16, static_cast<std::uint32_t>(types[n].vdisp));
            put(field + 20, types[n].attributes);
        }
        for (std::uint32_t n = 0; n < 3; ++n) put_text(out, SyntheticPe::at(at + 128 + 32 * n + 8), ".?AVName@@");
        const std::uint32_t key = 0x12345678;
        std::vector<std::uint32_t> rich{0x536e6144 ^ key, key, key, key};
        for (const auto& [product, objects] : products) rich.insert(rich.end(), {(product << 16 | 8447) ^ key, objects ^ key});
        rich.insert(rich.end(), {0x68636952, key});
        require(rich.size() <= 16, "the Rich header is too long for the fixture");
        for (std::size_t n = 0; n < rich.size(); ++n) put32(out, 0x40 + 4 * n, rich[n]);
        return out;
    }
    Bytes object() const
    {
        const auto data = 32 + 24 * static_cast<std::uint32_t>(types.size()) - (cut ? 8 : 0);
        struct Name { std::string text; std::uint32_t value; std::uint16_t section; std::uint8_t storage; };
        // A section symbol with its auxiliary record takes two places in the table.
        const std::uint32_t before = comdat ? 2 : 0;
        std::vector<Name> names{{"@comp.id", (vc6 ? 0x0bu : 0x5fu) << 16 | 8447, 0xffff, 3}, {std::string(record), 0, 1, 2},
                                {std::string(list), without_list ? 0u : 16u, static_cast<std::uint16_t>(without_list ? 0 : 1), 2}};
        for (std::uint32_t n = 0; n < types.size(); ++n) names.push_back({"??_R1" + std::to_string(n) + "A@A@Child@@8", 32 + 24 * n, 1, 2});
        const auto first_type = static_cast<std::uint32_t>(names.size());
        for (unsigned n = 0; n < 3; ++n) names.push_back({"??_R0?AVT" + std::to_string(n) + "@@@8", 0, 0, 2});
        std::vector<std::pair<std::uint32_t, std::uint32_t>> fields{{12, before + 2}};
        for (std::uint32_t n = 0; n < types.size(); ++n) fields.push_back({16 + 4 * n, before + 3 + n});
        for (std::uint32_t n = 0; n < types.size(); ++n)
            if (!without_type || n + 1 != types.size()) fields.push_back({32 + 24 * n, before + first_type + types[n].type});
        const std::uint32_t raw = 60, relocations = raw + data, symbols = relocations + 10 * static_cast<std::uint32_t>(fields.size());
        std::string strings;
        Bytes out(symbols + 18 * (before + names.size()));
        put16(out, 0, 0x14c);
        put16(out, 2, 1);
        put32(out, 8, symbols);
        put32(out, 12, before + static_cast<std::uint32_t>(names.size()));
        put_text(out, 20, ".rdata");
        put32(out, 36, data);
        put32(out, 40, raw);
        put32(out, 44, relocations);
        put16(out, 52, static_cast<std::uint16_t>(fields.size()));
        put32(out, 56, comdat ? 0x40301040 : 0x40300040);
        put32(out, raw, signature);
        put32(out, raw + 4, attributes);
        put32(out, raw + 8, count.value_or(static_cast<std::uint32_t>(types.size())));
        if (list_addend) put32(out, raw + 16 + 4 * (static_cast<std::uint32_t>(types.size()) - 1), 24);
        for (std::uint32_t n = 0; n < types.size(); ++n) {
            const auto field = raw + 32 + 24 * n;
            put32(out, field + 8, static_cast<std::uint32_t>(types[n].mdisp));
            put32(out, field + 12, static_cast<std::uint32_t>(types[n].pdisp));
            if (cut && n + 1 == types.size()) break;
            put32(out, field + 16, static_cast<std::uint32_t>(types[n].vdisp));
            put32(out, field + 20, types[n].attributes);
        }
        if (comdat) {
            put_text(out, symbols, ".rdata");
            put16(out, symbols + 12, 1);
            out[symbols + 16] = std::byte{3};
            out[symbols + 17] = std::byte{1};
            put32(out, symbols + 18, data);
            put16(out, symbols + 22, static_cast<std::uint16_t>(fields.size()));
            out[symbols + 32] = std::byte{2}; // Any copy.
        }
        for (std::size_t n = 0; n < fields.size(); ++n) {
            put32(out, relocations + 10 * n, fields[n].first);
            put32(out, relocations + 10 * n + 4, fields[n].second);
            put16(out, relocations + 10 * n + 8, 6);
        }
        for (std::size_t n = 0; n < names.size(); ++n) {
            const auto place = symbols + 18 * (before + n);
            put32(out, place + 4, static_cast<std::uint32_t>(4 + strings.size()));
            strings += names[n].text + '\0';
            put32(out, place + 8, names[n].value);
            put16(out, place + 12, names[n].section);
            out[place + 16] = static_cast<std::byte>(names[n].storage);
        }
        const auto table = out.size();
        out.resize(table + 4 + strings.size());
        put32(out, table, static_cast<std::uint32_t>(4 + strings.size()));
        put_text(out, table + 4, strings);
        return out;
    }
};
void write(const std::filesystem::path& path, const Bytes& bytes)
{
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}
struct Files {
    test::TempDir temporary{"repeated-bases"};
    std::filesystem::path folder = temporary.path() / "project";
    PeImage image;
    Files(const Class& original, const Class& yours, std::string compiler, bool mask = false) : image(parse_pe(original.image()))
    {
        auto project = create_project(image, "Repeated bases", "original.exe");
        if (!compiler.empty()) {
            project.schema_version = 3;
            project.required_features["toolchain"] = compiler.starts_with("watcom") ? 2 : 1;
            project.toolchain = std::move(compiler);
        }
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x2000; });
        project.modules = {{"m", "Module", "module.obj", "modules/m.toml"}};
        project.contributions = {{"c", "m", section->id, Rva{at}, 16, SectionKind::ReadOnlyData, 4}};
        project.symbols = {{"record", std::string(record), {}, "c", Rva{at}, SymbolBinding::External, SymbolKind::Data, 16},
                           {"list", std::string(list), {}, {}, Rva{original.without_list ? 0x2200 : at + 16}, SymbolBinding::External, SymbolKind::Data, {}}};
        if (!original.without_list)
            project.references = {{"field", "c", Rva{at + 12}, RelocationKind::Dir32, "list", 0, Rva{at + 16}}};
        if (mask) {
            DiffMask saved;
            saved.id = "flag";
            saved.image_sha256 = project.image.sha256;
            saved.unit = "m";
            saved.symbol = "record";
            saved.offset = 4;
            saved.size = 1;
            saved.note = "The compiler decides this";
            project.diff_configuration = with_diff_mask(project.diff_configuration, saved);
        }
        save_project_new(project, folder);
        write(temporary.path() / "module.obj", yours.object());
    }
    ProjectReadView model() const { return load_project_read_view(folder); }
    d::Result symbol() const
    {
        const auto view = model();
        const Listing listing(view, &image);
        const auto object = d::load_coff(temporary.path() / "module.obj");
        const auto index = d::find_definition(object, record).value();
        auto target = d::project_symbol_input(view, image, listing, "record");
        const auto base = d::read_rebuilt_symbol(object, index);
        d::match_repeated_bases(target, base, object, index, &image, view.toolchain());
        auto options = d::configured_options(view.diff_configuration());
        options.toolchain = view.toolchain();
        const auto result = d::compare(target, base, options);
        // The view of the bytes agrees with the comparison.
        const auto bytes = d::render_data_view(target, base, result, {});
        bool differs = false;
        for (const auto& row : bytes.rows) differs |= row.change != d::Change::Equal;
        require(differs == (result.strict_percent != 100), "the byte view and the comparison disagree");
        return result;
    }
    nlohmann::json report(std::string* text = nullptr) const
    {
        d::ProjectReportOptions options;
        options.rebuilt_root = temporary.path();
        const auto out = d::project_report(model(), image, options);
        if (text) *text = out.text;
        return nlohmann::json::parse(out.json);
    }
    nlohmann::json image_report(std::string* text = nullptr) const
    {
        d::ImageModeOptions options;
        options.rebuilt_root = temporary.path();
        const auto out = d::image_mode_report(model(), image, options);
        if (text) *text = out.text;
        return nlohmann::json::parse(out.json);
    }
};
nlohmann::json row_of(const nlohmann::json& report)
{
    for (const auto& row : report.at("symbols"))
        if (row.value("name", "") == record) return row;
    throw std::runtime_error("no row for the record");
}
bool says(const d::Result& result, std::string_view text)
{
    return std::ranges::any_of(result.annotations, [&](const auto& note) { return note.message.find(text) != std::string::npos; })
        && std::ranges::any_of(result.rows, [&](const auto& row) {
               return row.causes.empty() && row.note.find(text) != std::string::npos;
           });
}
d::Result compared(const Class& original, const Class& yours, std::string compiler = "msvc6")
{
    return Files(original, yours, std::move(compiler)).symbol();
}
void differs(const Class& original, const Class& yours, std::string_view why, std::string compiler = "msvc6")
{
    const auto result = compared(original, yours, std::move(compiler));
    require(result.strict_percent < 100 && !result.repeated_base_flag_ignored, "matches, but should differ: " + std::string(why));
    if (why.empty()) require(result.repeated_base_flag_note.empty(), "a note appears: " + result.repeated_base_flag_note);
    else require(says(result, why), "the reason is not given: " + std::string(why) + "; the note is: " + result.repeated_base_flag_note);
}

void the_flag_is_ignored_when_both_sides_repeat_a_base()
{
    for (const auto& [left, right] : {std::pair{1u, 5u}, std::pair{5u, 1u}, std::pair{3u, 7u}}) {
        const auto result = compared({left}, {right});
        require(result.complete && result.strict_percent == 100 && result.repeated_base_flag_ignored, "the flag counts");
        require(says(result, "VC6 sets it or leaves it out regardless of the class") && says(result, "doesn't count"), "the note is missing");
        require(d::unified_diff(result.rows).starts_with("note: attributes is "), "a unified diff without the note");
    }
    const auto same = compared({5}, {5});
    require(same.strict_percent == 100 && !same.repeated_base_flag_ignored && same.repeated_base_flag_note.empty(), "equal records get a note");
}
void a_class_without_a_repeated_base_differs()
{
    differs({1, single}, {5, single}, "no base class more than once in the original");
    differs({1}, {5, single}, "no base class more than once in your object");
}
void a_shared_virtual_base_is_there_once()
{
    // VC6 lists it once for each base that shares it, and never sets the flag for it.
    differs({3, shared}, {7, shared}, "no base class more than once in the original");
    differs({3, shared}, {7, mixed}, "no base class more than once in the original");
    differs({7, mixed}, {3, shared}, "no base class more than once in your object");
    require(compared({3, mixed}, {7, mixed}).strict_percent == 100, "a base that is there both ways isn't repeated");
}
void a_malformed_list_shows_nothing()
{
    for (const std::uint32_t count : {4u, 5000u}) {
        auto original = Class{1}, yours = Class{5};
        original.count = yours.count = count;
        differs(original, yours, "the base classes of the original can't be read");
    }
    auto yours = Class{5};
    yours.list_addend = true;
    differs({1}, yours, "of your object can't be read: its base class array (??_R2)");
    yours = {5};
    yours.cut = true;
    differs({1}, yours, "a base class descriptor (??_R1) is not complete");
}
void other_bits_and_fields_count()
{
    differs({1}, {7}, "");
    differs({1}, {0}, "");
    differs({1}, {0x105}, "");
    auto other = Class{5};
    other.signature = 1;
    const auto result = compared({1}, other);
    require(result.strict_percent < 100 && result.repeated_base_flag_ignored, "the signature is ignored");
    const auto count = compared({1}, {5, {{0}, {1, 0, -1, 0, 2}, {1, 8, -1, 0, 2}, {2}}});
    require(count.strict_percent < 100, "the number of base classes is ignored");
}
void base_classes_that_cannot_be_read_differ()
{
    auto original = Class{1}, yours = Class{5};
    original.without_list = true;
    differs(original, {5}, "of the original can't be read");
    yours.without_list = true;
    differs({1}, yours, "of your object can't be read");
    original = {1};
    original.without_type = true;
    differs(original, {5}, "a type descriptor (??_R0) can't be read");
    yours = {5};
    yours.without_type = true;
    differs({1}, yours, "a base class descriptor (??_R1) can't be read");
    differs({1, {}}, {5, {}}, "its number of base classes is not valid");
}
void only_vc6_is_covered()
{
    differs({1}, {5}, "", "msvc5");
    differs({1}, {5}, "", "watcom10.6");
    // A project that doesn't say its compiler: both files have to show it.
    require(compared({1}, {5}, "").strict_percent == 100, "the files show VC6, but the flag counts");
    auto original = Class{1}, yours = Class{5};
    // Imports, objects without a product and VC6's C compiler don't matter. Another compiler with as many objects does.
    original.products = {{0x0b, 7}, {0x0a, 90}, {1, 300}, {0, 20}};
    require(compared(original, yours, "").strict_percent == 100, "a VC6 program with many imports isn't recognized");
    // A small program: the runtime library brings more assembler objects than the program has C++ objects.
    original.products = {{0x0b, 3}, {0x0e, 10}, {0x0a, 40}, {0x13, 9}};
    require(compared(original, yours, "").strict_percent == 100, "the assembler objects of the runtime library count");
    original.products = {{0x0b, 3}, {0x06, 5}, {0x04, 15}, {0x0c, 18}};
    require(compared(original, yours, "").strict_percent == 100, "the objects of tools count");
    // VC5, and the first and last numbers of a later one.
    for (const std::uint32_t product : {0x08u, 0x5fu, 0x68u}) {
        original.products = {{0x0b, 3}, {0x0e, 10}, {product, 3}};
        differs(original, yours, "the original doesn't show", "");
    }
    for (const std::uint32_t others : {7, 90}) {
        original.products = {{0x0b, 7}, {0x60, others}, {1, 300}};
        differs(original, yours, "the original doesn't show", "");
        require(compared(original, yours).strict_percent == 100, "the project's setting doesn't settle it");
    }
    original.products = {{0x60, 7}};
    differs(original, yours, "the original doesn't show", "");
    yours.vc6 = false;
    differs({1}, yours, "nothing in your object shows");
    differs(original, yours, "", "");
}
void reports_count_the_records()
{
    constexpr std::string_view line = "1 RTTI record matches apart from a flag that VC6 sets or leaves out regardless of the class\n";
    const Files files({1}, {5}, "msvc6"), other({1, single}, {5, single}, "msvc6");
    std::string text;
    auto report = files.report(&text);
    require(row_of(report).at("state") == "exact" && row_of(report).at("repeated_base_flag_ignored") == true
                && report.at("repeated_base_flags_ignored") == 1 && text.find(line) != std::string::npos,
            "the project report: " + row_of(report).dump());
    report = files.image_report(&text);
    require(row_of(report).at("state") == "matched" && row_of(report).at("repeated_base_flag_ignored") == true
                && report.at("summary").at("repeated_base_flags_ignored") == 1 && text.find(line) != std::string::npos,
            "the image report: " + row_of(report).dump());
    for (const auto image : {false, true}) {
        report = image ? other.image_report(&text) : other.report(&text);
        require(!row_of(report).contains("repeated_base_flag_ignored") && row_of(report).at("strict_percent") < 100
                    && (image ? report.at("summary") : report).at("repeated_base_flags_ignored") == 0 && text.find("RTTI record") == std::string::npos,
                "a record that differs is counted: " + row_of(report).dump());
    }
}
void a_further_copy_is_not_in_the_count()
{
    auto yours = Class{5};
    yours.comdat = true;
    const Files files({1}, yours, "msvc6");
    write(files.temporary.path() / "other.obj", yours.object());
    const auto report = files.image_report();
    std::size_t counted = 0, further = 0;
    for (const auto& row : report.at("symbols"))
        if (row.value("name", "") == record) {
            require(row.at("state") == "matched" && row.at("repeated_base_flag_ignored") == true, "a copy differs: " + row.dump());
            ++(row.value("count_symbol", true) ? counted : further);
        }
    require(counted == 1 && further == 1 && report.at("summary").at("repeated_base_flags_ignored") == 1,
            std::to_string(counted) + " counted and " + std::to_string(further) + " further rows");
}
void a_linked_executable_gives_its_own_base_classes()
{
    // The object has the base class twice both times. Only the executable's list counts.
    for (const auto& types : {repeated, shared}) {
        const Files files({1}, {5}, "msvc6");
        auto linked = Class{5, types};
        const auto exe = parse_pe(linked.image());
        const auto symbol = [](std::string_view name, std::uint32_t offset, std::string_view origin) {
            char line[200];
            std::snprintf(line, sizeof line, " 0002:%08x %s %08x %s\n", offset, std::string(name).c_str(), base_address + 0x2000 + offset, std::string(origin).c_str());
            return std::string(line);
        };
        std::string map = "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
                          " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n 0002:00000000 00000400H .rdata DATA\n"
                          " Address Publics by Value Rva+Base Lib:Object\n";
        map += symbol(record, 0x100, "module.obj") + symbol(list, 0x110, "module.obj");
        for (std::uint32_t n = 0; n < 3; ++n) map += symbol("??_R1" + std::to_string(n) + "A@A@Child@@8", 0x120 + 24 * n, "module.obj");
        for (std::uint32_t n = 0; n < 3; ++n) map += symbol("??_R0?AVT" + std::to_string(n) + "@@@8", 0x180 + 32 * n, "types.obj");
        map += " entry point at 0001:00000000\n Static symbols\n";
        d::LinkObjectInput input{"m", "module.obj", d::load_coff(files.temporary.path() / "module.obj"), {}, {}};
        input.comparison_unit = "m";
        const auto evidence = d::analyze_linked_objects(d::parse_link_map(map), exe, std::span(&input, 1));
        d::ProjectReportOptions options;
        options.linked_source = d::capture_linked_project_source(evidence, exe);
        const auto view = files.model();
        const auto report = d::project_report(view, files.image, options);
        const auto json = nlohmann::json::parse(report.json);
        const auto row = row_of(json);
        const bool twice = types[1].attributes == 2;
        require((row.at("strict_percent") == 100) == twice && row.contains("repeated_base_flag_ignored") == twice
                    && json.at("repeated_base_flags_ignored") == (twice ? 1 : 0),
                "the linked report: " + row.dump());

        const auto selected = d::compare_selected_linked_symbol(view, files.image, exe, evidence, "m", "record", "m", std::nullopt,
                                                                view.diff_configuration(), std::nullopt, 100, std::nullopt);
        const auto text = d::linked_symbol_text(selected, false);
        require(text.find(twice ? "so this difference doesn't count" : "no base class more than once in your executable") != std::string::npos,
                "the comparison of one symbol gives no reason: " + text);

        d::LinkedOptions raw_options;
        raw_options.row_limit = 8192;
        const auto raw = d::compare_linked_images(files.image, exe, raw_options);
        d::LinkedTodoInput todo;
        todo.target = &files.image;
        todo.base = &exe;
        todo.raw = &raw;
        todo.objects = &evidence;
        todo.rows = d::linked_todo_symbols(report.json).rows;
        const auto list_text = d::linked_todo_text(d::linked_todo(std::move(todo)));
        require((list_text.find("100.00% match, apart from a flag that VC6 sets or leaves out regardless of the class") != std::string::npos) == twice,
                "To do: " + list_text);
    }
}
void a_saved_mask_still_works()
{
    // The same mask on a record that the rule covers and on one that it doesn't.
    for (const auto& types : {repeated, single}) {
        const auto row = row_of(Files({1, types}, {5, types}, "msvc6", true).image_report());
        const bool twice = types[2].type == 1;
        require(row.at("effective_strict_percent") == 100 && (row.at("strict_percent") == 100) == twice, "with a mask: " + row.dump());
    }
}
void a_package_needs_the_original()
{
    const Files files({1}, {5}, "msvc6");
    const auto folder = files.temporary.path() / "package";
    export_project(load_project_snapshot(files.folder), files.image, folder);
    const auto package = d::load_package(folder);
    const auto object = d::load_coff(files.temporary.path() / "module.obj");
    const auto& symbol = package.select(package.units()[0].id, std::string(record));
    for (const auto* image : {static_cast<const PeImage*>(nullptr), &files.image}) {
        auto target = package.input(symbol);
        const auto index = package.select_base_pair(symbol, object).index;
        auto base = package.read_base(symbol, object, index);
        package.apply_compiler_rules(symbol, target, base, object, index, image);
        const auto result = d::compare(target, base);
        require((result.strict_percent == 100) == (image != nullptr), "the package comparison is wrong");
        require(image || says(result, "without the original executable"), "the reason is missing: " + result.repeated_base_flag_note);
    }
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_class_without_a_repeated_base_differs", a_class_without_a_repeated_base_differs},
        {"a_further_copy_is_not_in_the_count", a_further_copy_is_not_in_the_count},
        {"a_linked_executable_gives_its_own_base_classes", a_linked_executable_gives_its_own_base_classes},
        {"a_malformed_list_shows_nothing", a_malformed_list_shows_nothing},
        {"a_package_needs_the_original", a_package_needs_the_original},
        {"a_saved_mask_still_works", a_saved_mask_still_works},
        {"a_shared_virtual_base_is_there_once", a_shared_virtual_base_is_there_once},
        {"base_classes_that_cannot_be_read_differ", base_classes_that_cannot_be_read_differ},
        {"only_vc6_is_covered", only_vc6_is_covered},
        {"other_bits_and_fields_count", other_bits_and_fields_count},
        {"reports_count_the_records", reports_count_the_records},
        {"the_flag_is_ignored_when_both_sides_repeat_a_base", the_flag_is_ignored_when_both_sides_repeat_a_base},
    });
}
