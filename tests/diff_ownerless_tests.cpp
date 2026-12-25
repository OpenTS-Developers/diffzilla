// A project with named symbols from a names list and no modules: your object's definitions pair with them by
// exact linkage name and are scored, and nothing is written to the mapping.
#include "diff_image_mode.hpp"
#include "diff_original_ends.hpp"
#include "diff_image_store.hpp"
#include "diff_image_run.hpp"
#include "diff_image_replay.hpp"
#include "diff_report_mask_registry.hpp"
#include "revision_editor.hpp"
#include "diff_project.hpp"
#include "diff_decision_index.hpp"
#include "diffzilla/diff_linked.hpp"
#include "named_index.hpp"
#include "output_reads.hpp"
#include "reached_code.hpp"
#include "table_leads.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_archive_fixture.hpp"
#include "diff_fixture.hpp"
#include "spec_harness.hpp"
#include "diffzilla/project_read.hpp"
#include "json.hpp"
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <regex>
#include <stdexcept>
#include <tuple>
#include "test_case.hpp"
#include "omf_library_fixture.hpp"

namespace {
using namespace diffzilla;
using namespace diffzilla::testing::codeview;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using diffzilla::test::need;
void need(bool value, const char* message, const Json* details)
{
    if (!value && details) std::cerr << details->dump(1).substr(0, 6000) << '\n';
    diffzilla::test::need(value, message);
}

constexpr std::uint32_t text_flags = 0x60500020, data_flags = 0xc0300040;
constexpr std::uint8_t external = 2, static_symbol = 3;
constexpr std::uint16_t function_type = 0x20;
constexpr std::uint32_t dir32 = 6, rel32 = 20;

Bytes body(std::initializer_list<unsigned> values)
{
    Bytes out;
    for (const auto value : values) out.u(value, 1);
    return out;
}

// The original: three functions and some data, all named and none owned.
//   0x1000 _f: push ebp; mov ebp,esp; call _g; mov eax,[_gArr+8]; pop ebp; ret
//   0x1010 _g: xor eax,eax; ret
//   0x1020 _h: call 0x1040 (no name); mov eax,[0x403100] (no name); ret
//   0x1040 (no name): xor eax,eax; ret
//   0x3000 _gArr, 16 bytes in the names list; 0x3020 _t, int[10] with no size; 0x3048 _after
//   0x3060 and 0x3070 _dup: one static name at two addresses
struct Original {
    fs::path directory;
    std::vector<std::byte> bytes;
    Project project;
    explicit Original(fs::path where) : directory(std::move(where))
    {
        fs::create_directories(directory);
        testing::SyntheticPe shape;
        shape.imports = false;
        shape.declare_table = false;
        bytes = shape.build();
        put(0x1000, {0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0x5d, 0xc3, 0xcc});
        put_word(0x1004, 0x1010 - (0x1004 + 4));
        put_word(0x1009, base() + 0x3008);
        put(0x1010, {0x33, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc});
        put(0x1020, {0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc});
        put_word(0x1021, 0x1040 - (0x1021 + 4));
        put_word(0x1026, base() + 0x3100);
        put(0x1040, {0x33, 0xc0, 0xc3, 0xcc});
        for (unsigned n = 0; n < 4; ++n) put_word(0x3000 + 4 * n, 0x10 * (n + 1));
        for (unsigned n = 0; n < 10; ++n) put_word(0x3020 + 4 * n, n + 1);
        put_word(0x3048, 0x77);
        put_word(0x3060, 0x61);
        put_word(0x3070, 0x62);
        project = create_project(parse_pe(bytes), "Names only", "original.exe");
        function("f", "_f", 0x1000);
        function("g", "_g", 0x1010);
        function("h", "_h", 0x1020);
        data("gArr", "_gArr", 0x3000, 16);
        data("t", "_t", 0x3020);
        data("after", "_after", 0x3048, 4);
        data("dup-1", "_dup", 0x3060, {}, SymbolBinding::Local);
        data("dup-2", "_dup", 0x3070, {}, SymbolBinding::Local);
    }
    std::uint32_t base() const { return parse_pe(bytes).image_base(); }
    void put(std::uint32_t rva, std::initializer_list<unsigned> values)
    {
        auto at = parse_pe(bytes).file_offset(Rva{rva}, values.size()).value();
        for (const auto value : values) bytes.at(at++) = std::byte(value);
    }
    void put_word(std::uint32_t rva, std::uint32_t value)
    {
        put(rva, {value & 255, (value >> 8) & 255, (value >> 16) & 255, value >> 24});
    }
    void function(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {})
    {
        project.symbols.push_back({id, name, {}, {}, Rva{rva}, SymbolBinding::External, SymbolKind::Function, size});
    }
    void data(const char* id, const char* name, std::uint32_t rva, std::optional<std::uint64_t> size = {},
              SymbolBinding binding = SymbolBinding::External)
    {
        project.symbols.push_back({id, name, {}, {}, Rva{rva}, binding, SymbolKind::Data, size});
    }
    ProjectSymbol& symbol(std::string_view id)
    {
        return *std::ranges::find(project.symbols, id, &ProjectSymbol::id);
    }
    // Saves the mapping and the image into a new folder.
    fs::path save(std::string_view name)
    {
        const auto root = directory / name;
        fs::create_directories(root);
        save_project_new(project, root / "project");
        testing::PdbDiffFixture::write(root / "original.exe", bytes);
        return root;
    }
};

// Your object: the same functions and data, with relocations where the original has addresses.
std::vector<std::byte> your_object(bool with_dup = true)
{
    // Symbols: 0 .text, 1 .data, 2 _f, 3 _g, 4 _h, 5 _gArr, 6 _t, 7 _unk, 8 _q, 9 _dup
    auto text = body({0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0xa1, 8, 0, 0, 0, 0x5d, 0xc3, 0xcc,
                      0x33, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                      0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3});
    Bytes data;
    for (unsigned n = 0; n < 4; ++n) data.u(0x10 * (n + 1), 4);
    for (unsigned n = 0; n < 8; ++n) data.u(n + 1, 4);
    data.u(0x61, 4);
    std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}, {".data", 0, 2, static_symbol},
                                   {"_f", 0, 1, external, function_type}, {"_g", 16, 1, external, function_type},
                                   {"_h", 32, 1, external, function_type}, {"_gArr", 0, 2, external},
                                   {"_t", 16, 2, external}, {"_unk", 0, 0, external, function_type},
                                   {"_q", 0, 0, external}};
    if (with_dup) symbols.push_back({"_dup", 48, 2, static_symbol});
    return coff({{".text", text, text_flags, {{4, 3, rel32}, {9, 5, dir32}, {33, 7, rel32}, {38, 8, dir32}}},
                 {".data", data, data_flags, {}}},
                symbols);
}

struct Compared {
    d::NoModuleInputs inputs;
    d::Result result;
};
Compared compare(const fs::path& root, std::string_view symbol)
{
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto object = d::load_coff(root / "yours.obj");
    const auto id = d::ownerless_selection(model, symbol);
    need(id.has_value(), "The name should select a symbol that no module owns");
    const auto original = d::ownerless_symbol_input(model, image, listing, *id, *index);
    const auto pair = d::select_base_pair_by_name(object, model, original->input, "object:yours.obj");
    auto inputs = d::no_module_inputs(model, image, listing, *index, *id, object, pair.index);
    auto result = d::compare(inputs.original, inputs.yours, d::configured_options(model.diff_configuration()));
    return {std::move(inputs), std::move(result)};
}
fs::path ready(Original& original, std::string_view name)
{
    const auto root = original.save(name);
    testing::PdbDiffFixture::write(root / "yours.obj", your_object());
    return root;
}
std::string text_of(const d::Result& result)
{
    std::string out;
    for (const auto& row : result.rows)
        for (const auto* line : {row.target ? &*row.target : nullptr, row.base ? &*row.base : nullptr})
            if (line)
                for (const auto& token : line->tokens) out += token.text + ' ';
    return out;
}
// Every file of the project folder, by relative path, with its bytes. The lock every command takes is left out:
// any command that opens the project creates it.
std::map<std::string, std::string> files_of(const fs::path& folder)
{
    std::map<std::string, std::string> files;
    for (const auto& entry : fs::recursive_directory_iterator(folder)) {
        if (!entry.is_regular_file()) continue;
        const auto name = fs::relative(entry.path(), folder).generic_string();
        if (name == ".local/diffzilla/lock") continue;
        std::ifstream in(entry.path(), std::ios::binary);
        files[name] = {std::istreambuf_iterator<char>(in), {}};
    }
    return files;
}
Json cli_json(const diffzilla::test::TempDir& scratch, const fs::path& root, std::vector<std::string> extra)
{
    std::vector<std::string> arguments{"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
                                       "--format", "json"};
    arguments.insert(arguments.end(), extra.begin(), extra.end());
    const auto run = diffzilla::spec::run_cli(scratch, arguments);
    try {
        return Json::parse(run.output);
    } catch (const std::exception&) {
        throw std::runtime_error("diffzilla gave no JSON (exit " + std::to_string(run.status) + "): " + run.output.substr(0, 600));
    }
}
} // namespace

TEST_CASE(an_exact_name_pairs_and_scores_without_a_module)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "exact");
    const auto f = compare(root, "_f");
    // The call to _g and the load from _gArr+8 both name what your object names.
    need(f.result.complete && f.result.strict_percent == 100, "_f should pair by name and score 100%");
    need(f.inputs.extent == "discovered" && f.inputs.original.extent_source == d::ExtentSource::Inferred,
         "The original's end should come from discovery");
    std::size_t named = 0;
    for (const auto& field : f.inputs.original.references)
        named += field.target_name == "_g" || (field.target_name == "_gArr" && field.addend == 8);
    need(named == 2, "The call and the load should be named from the original's own names");
    const auto g = compare(root, "_g");
    need(g.result.complete && g.result.strict_percent == 100, "_g should pair by name and score 100%");
}

TEST_CASE(an_address_with_no_name_still_has_a_score)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "unnamed");
    const auto h = compare(root, "_h");
    if (!h.result.complete) for (const auto& line : h.result.diagnostics) std::cerr << line << '\n';
    need(h.result.complete, "A field with no name should not stop the comparison");
    need(h.result.strict_percent < 100 && h.result.strict_percent > 0, "A field with no name never equals a named one");
    need(text_of(h.result).find("(no name)") != std::string::npos, "A field with no name should read (no name)");
}

TEST_CASE(a_load_inside_sized_data_names_its_symbol)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "inside");
    const auto data = compare(root, "_gArr");
    need(data.inputs.extent == "mapped" && data.result.strict_percent == 100,
         "Sized data should compare over the size the names list gives");
    // Without the size the load at +8 has no symbol to name, so _f differs.
    original.symbol("gArr").size.reset();
    const auto unsized = original.save("unsized");
    testing::PdbDiffFixture::write(unsized / "yours.obj", your_object());
    need(compare(unsized, "_f").result.strict_percent < 100, "A load into unsized data should not be named");
}

TEST_CASE(a_size_taken_from_your_object_is_never_exact)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "borrowed");
    // int t[10] in the original, int t[8] in your object, and the first eight equal.
    const auto t = compare(root, "_t");
    need(t.inputs.extent == "from-object" && t.inputs.original.extent_source == d::ExtentSource::FromObject &&
             t.inputs.original.size == 32,
         "With no recorded size the original's end should be your object's");
    need(t.result.strict_percent == 100 && !t.result.extent_confirmed, "A size from your object should never confirm");
    original.symbol("t").size = 40;
    const auto sized = original.save("sized");
    testing::PdbDiffFixture::write(sized / "yours.obj", your_object());
    const auto stated = compare(sized, "_t");
    need(stated.inputs.extent == "mapped" && stated.inputs.original.size == 40 && stated.result.strict_percent < 100,
         "The size the names list gives should be compared");
}

namespace {
// Your object with one data symbol whose COMDAT allocation states its size: `words` ints counting from 1.
std::vector<std::byte> stated_t(unsigned words)
{
    Bytes data;
    for (unsigned n = 0; n < words; ++n) data.u(n + 1, 4);
    // The second symbol becomes the section's own, with the COMDAT record.
    return unique_data_comdat(coff({{".data", data, data_flags, {}}}, {{"_t", 0, 1, external}, {"_pad", 0, 1, static_symbol}}));
}
Compared compare_object(const fs::path& root, const std::vector<std::byte>& object_bytes, std::string_view symbol,
                        d::ProjectCaptureLimits limits = {})
{
    testing::PdbDiffFixture::write(root / "stated.obj", object_bytes);
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto object = d::load_coff(root / "stated.obj");
    const auto id = d::ownerless_selection(model, symbol);
    need(id.has_value(), "The name should select a symbol that no module owns");
    const auto original = d::ownerless_symbol_input(model, image, listing, *id, *index, limits);
    const auto pair = d::select_base_pair_by_name(object, model, original->input, "object:stated.obj");
    auto inputs = d::no_module_inputs(model, image, listing, *index, *id, object, pair.index, limits);
    auto result = d::compare(inputs.original, inputs.yours, d::configured_options(model.diff_configuration()));
    return {std::move(inputs), std::move(result)};
}
} // namespace

TEST_CASE(the_next_name_bounds_the_original_and_never_ends_it)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // int t[10] in the original with a name inside it at t+32, and your object states int t[8].
    original.data("inner", "_inner", 0x3040);
    const auto root = original.save("interior");
    const auto t = compare_object(root, stated_t(8), "_t");
    need(d::stated_extent(t.inputs.yours.extent_source) && t.inputs.yours.size == 32,
         "The fixture should state your object's size");
    need(t.inputs.original.size == 32 && t.result.strict_percent == 100, "The first eight ints should be equal");
    need(!t.result.extent_confirmed && t.inputs.original.extent_source == d::ExtentSource::FromObject,
         "A name inside the original's data is a bound on what is read, not where it ends");
}

TEST_CASE(a_window_cut_at_the_capture_limit_is_never_size_evidence)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = original.save("capped");
    // _t runs 40 bytes to the next name, the capture limit stops reading at 16, and your object states 16.
    d::ProjectCaptureLimits limits;
    limits.initialized_bytes = 16;
    const auto equal = compare_object(root, stated_t(4), "_t", limits);
    need(equal.inputs.original.size == 16 && equal.result.strict_percent == 100,
         "The sixteen bytes read should be equal");
    need(!equal.result.extent_confirmed, "Equality at the capture limit should leave the size unconfirmed");
    const auto longer = compare_object(root, stated_t(6), "_t", limits);
    need(!longer.result.extent_confirmed && !longer.result.complete,
         "Your object past the capture limit should leave the comparison unfinished and the size unconfirmed");
}

TEST_CASE(no_name_is_shown_with_its_address_and_never_compared_as_a_name)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "unnamed-identity");
    // The call in _h goes to 0x1040, which has no name: the row shows that address.
    std::ostringstream address;
    address << "0x" << std::hex << original.base() + 0x1040;
    const auto h = compare(root, "_h");
    const auto shown = text_of(h.result);
    const auto at = shown.find(address.str());
    need(at != std::string::npos && shown.find_first_not_of(' ', at + address.str().size()) == shown.find("(no name)", at),
         ("A field with no name should read its address and (no name): " + text_of(h.result)).c_str());
    // Your object's targets are literally called "(no name)": that is a name, and the original has none there.
    auto renamed = coff({{".text", body({0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0xa1, 8, 0, 0, 0, 0x5d, 0xc3, 0xcc,
                                        0x33, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                                        0xe8, 0, 0, 0, 0, 0xa1, 0, 0, 0, 0, 0xc3}),
                          text_flags, {{33, 4, rel32}, {38, 5, dir32}}}},
                        {{".text", 0, 1, static_symbol}, {"_f", 0, 1, external, function_type}, {"_g", 16, 1, external, function_type},
                         {"_h", 32, 1, external, function_type}, {"(no name)", 0, 0, external, function_type}, {"(no name)", 0, 0, external}});
    const auto literal = compare_object(root, renamed, "_h");
    need(literal.result.complete && literal.result.strict_percent < 100,
         "A symbol named (no name) should not equal an address with no name");
    // Two fields with no name are never equal by their text.
    d::SymbolInput left;
    left.name = "_x";
    left.storage = d::Storage::Code;
    left.size = 6;
    left.extent_source = d::ExtentSource::Mapping;
    left.bytes = body({0xe8, 0, 0, 0, 0, 0xc3});
    d::Reference field;
    field.offset = 1;
    field.type = rel32;
    field.no_name = true;
    left.references = {field};
    auto right = left;
    left.references.front().observed_address = 0x401040;
    right.references.front().observed_address = 0x401040;
    const auto same = d::compare(left, right, {});
    need(same.complete && same.strict_percent < 100, "Two fields with no name should never be equal");
}

TEST_CASE(a_static_name_at_two_addresses_is_ambiguous)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "static");
    const auto model = load_project_read_view(root / "project");
    bool refused = false;
    try {
        (void)d::ownerless_selection(model, "_dup");
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Two symbols that no module owns with one name should not choose one");
    need(d::ownerless_selection(model, "dup-2") == std::optional<StableId>("dup-2"), "A stable ID still selects one");
}

TEST_CASE(the_mapping_alone_is_read_once_per_revision)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "cached");
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto first = d::ownerless_symbol_input(model, image, listing, "f", *index);
    const auto analyses = index->analyses();
    const auto again = d::ownerless_symbol_input(model, image, listing, "f", *index);
    need(first == again && index->analyses() == analyses, "The mapping-only part should be kept in the revision's index");
    bool owned = false;
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
    const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
    project.contributions = {{"code", "unit", text, Rva{0x1000}, 0x10, SectionKind::Code, 1}};
    original.symbol("f").contribution_id = "code";
    const auto with_module = original.save("owned");
    const auto owned_model = load_project_read_view(with_module / "project");
    const Listing owned_listing(owned_model, &image);
    need(!d::ownerless_selection(owned_model, "_f"), "An owned symbol is compared through its module");
    try {
        (void)d::ownerless_symbol_input(owned_model, image, owned_listing, "f", *detail::shared_named_index(owned_model, image));
    } catch (const ValidationError&) {
        owned = true;
    }
    need(owned, "An owned symbol should not be read as one with no module");
}

TEST_CASE(the_command_line_compares_and_writes_nothing)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "cli");
    const auto before = files_of(root / "project");
    const auto object = (root / "yours.obj").string();
    const auto f = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", object});
    // With no objects folder, the object's key is its whole path.
    need(f.at("no_module") == true && f.at("unit_id").is_null() &&
             f.at("object_key") == "object:" + fs::absolute(root / "yours.obj").lexically_normal().generic_string() &&
             f.at("extent") == "discovered" && f.at("strict_percent") == 100 && f.at("pairing_rule") == "exact linkage name",
         "The command line should pair _f by name with no module", &f);
    const auto t = cli_json(scratch, root, {"--symbol", "_t", "--rebuilt-object", object});
    need(t.at("extent") == "from-object" && t.at("extent_confirmed") == false && t.at("strict_percent") == 100 &&
             t.at("target_bytes") == 32,
         "A size from your object should read as unconfirmed");
    const auto missing = diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image",
                                                            (root / "original.exe").string(), "--symbol", "_f"});
    need(missing.status != 0 && missing.output.find("This symbol has no module yet; pass --rebuilt-object.") != std::string::npos,
         "Without an object the command should say what to pass");
    const auto image_run = diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image",
                                                              (root / "original.exe").string(), "--rebuilt-object", object,
                                                              "--symbol", "_h"});
    need(image_run.output.find("(no name)") != std::string::npos, "The text report should show (no name): " + image_run.output.substr(0, 3000));
    {
        // Two members of one name: the linker index chooses by the linkage name _f, also when --symbol is the stable ID f.
        const auto payload = read_binary(root / "yours.obj");
        std::vector<std::byte> index(4 + 2 * 4);
        for (const char c : std::string_view("_f\0_other\0", 10)) index.push_back(std::byte(static_cast<unsigned char>(c)));
        std::vector<std::byte> lib;
        for (const char c : std::string_view("!<arch>\n")) lib.push_back(std::byte(static_cast<unsigned char>(c)));
        testing::archive_append(lib, "/", index);
        std::vector<std::uint32_t> headers;
        for (int n = 0; n < 2; ++n) {
            headers.push_back(static_cast<std::uint32_t>(lib.size()));
            testing::archive_append(lib, "yours.obj/", payload);
        }
        const auto big = [&](std::size_t at, std::uint32_t value) {
            for (unsigned i = 0; i < 4; ++i) lib.at(8 + 60 + at + i) = std::byte((value >> (24 - 8 * i)) & 255);
        };
        big(0, 2); big(4, headers[1]); big(8, headers[0]);
        testing::PdbDiffFixture::write(root / "two.lib", lib);
        const auto by_id = cli_json(scratch, root, {"--symbol", "f", "--rebuilt-object", (root / "two.lib").string(),
                                                    "--archive-member", "yours.obj"});
        need(by_id.at("strict_percent") == 100 && by_id.at("base_archive").at("member_index") == 2,
             "A stable ID should choose the member through the original's linkage name", &by_id);
        // With no --archive-member the linker index alone chooses the member.
        const auto by_index = cli_json(scratch, root, {"--symbol", "f", "--rebuilt-object", (root / "two.lib").string()});
        need(by_index.at("strict_percent") == 100 && by_index.at("base_archive").at("member_index") == 2,
             "With no member name, the linker index should choose the member for the linkage name", &by_index);
        fs::remove(root / "two.lib");
    }
    const auto after = files_of(root / "project");
    std::string changed;
    for (const auto& [name, bytes] : after)
        if (!before.contains(name) || before.at(name) != bytes) changed += " " + name;
    for (const auto& [name, bytes] : before)
        if (!after.contains(name)) changed += " -" + name;
    need(changed.empty(), "Comparing should leave every project file as it was:" + changed);
}

namespace {
const Json& row(const Json& report, std::string_view name, std::string_view input = {})
{
    for (const auto& item : report.at("symbols"))
        if (item.at("name").get_ref<const std::string&>() == name && (input.empty() || item.at("input").get_ref<const std::string&>() == input)) return item;
    throw std::runtime_error("Missing image row " + std::string(name) + " in " + report.at("symbols").dump().substr(0, 2000));
}
// The group of competing definitions a row names.
const Json& competition(const Json& report, const Json& item)
{
    for (const auto& group : report.at("competitions"))
        if (group.at("id") == item.at("competition")) return group;
    throw std::runtime_error("Unresolved competition identity");
}
Json image_report(const fs::path& root, const fs::path& objects)
{
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    return Json::parse(d::image_mode_report(model, image, options).json);
}
// Your object with only _g, as a COMDAT when asked.
std::vector<std::byte> only_g(bool shared, std::initializer_list<unsigned> code = {0x33, 0xc0, 0xc3})
{
    const auto text = body(code);
    return coff({{".text", text, text_flags | (shared ? 0x1000u : 0u), {}}},
                {{".text", 0, 1, static_symbol}, {"_g", 0, 1, external, function_type}});
}
// Counts reads of each object by file name while it lives.
struct ReadCounter {
    static inline std::mutex mutex;
    static inline std::map<std::string, std::size_t> reads;
    ReadCounter()
    {
        std::lock_guard lock(mutex);
        reads.clear();
        detail::set_output_read_observer([](detail::OutputRead kind, const fs::path& path) {
            if (kind != detail::OutputRead::Object) return;
            std::lock_guard lock(mutex);
            ++reads[path.filename().string()];
        });
    }
    ~ReadCounter() { detail::set_output_read_observer(nullptr); }
};
} // namespace

TEST_CASE(image_mode_pairs_and_scores_names_only)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "image");
    const auto objects = root / "objects";
    fs::create_directories(objects);
    fs::copy_file(root / "yours.obj", objects / "yours.obj");
    const auto before = files_of(root / "project");
    const auto report = image_report(root, objects);
    for (const auto* name : {"_f", "_g", "_h", "_gArr", "_t"}) {
        const auto& item = row(report, name);
        need(item.at("no_module") == true && item.at("module_id").is_null() &&
                 item.at("ownership") == Json{{"finding", "not-owned"}} && item.at("state") != "incomplete" &&
                 !item.at("strict_percent").is_null(),
             "A named symbol with no module should pair and score", &item);
    }
    need(row(report, "_f").at("strict_percent") == 100 && row(report, "_f").at("extent") == "discovered",
         "_f should score 100% over its discovered end", &report);
    const auto& t = row(report, "_t");
    need(t.at("extent") == "from-object" && t.at("state") == "bytes-match" && t.at("extent_confirmed") == false &&
             t.at("target_extent_source") == static_cast<int>(d::ExtentSource::FromObject),
         "Matching bytes over your object's own extent should leave the original size unknown", &t);
    need(row(report, "_gArr").at("extent") == "mapped", "A size from the names list is the mapping's");
    need(row(report, "_dup").at("state") == "ambiguous", "A static name at two addresses should stay ambiguous");
    need(report.at("summary").at("not_owned") == 5, "Each named symbol with no module counts once", &report.at("summary"));
    need(files_of(root / "project") == before, "Image mode should write nothing to the project");
}

namespace {
// The state a row reads, from a single comparison's result.
std::string state_of(const d::Result& result)
{
    const auto& measured = d::scored_result(result);
    const auto score = d::strict_score(result, false);
    if (!measured.complete || !score) return "incomplete";
    if (*score < 100) return "differing";
    return measured.extent_confirmed ? "matched" : measured.bytes_match_size_unknown ? "bytes-match" : "extent-unconfirmed";
}
// Every no-module row of a folder run against the single comparison of the same name: score, inputs, whether
// the size is confirmed, and the state. Returns the extent words seen.
std::set<std::string> rows_agree(const fs::path& root)
{
    const auto objects = root / "objects";
    fs::create_directories(objects);
    fs::copy_file(root / "yours.obj", objects / "yours.obj", fs::copy_options::overwrite_existing);
    const auto report = image_report(root, objects);
    std::set<std::string> words;
    for (const auto& item : report.at("symbols")) {
        if (!item.contains("no_module")) continue;
        const auto single = compare(root, item.at("name").get<std::string>());
        const auto score = d::strict_score(single.result, false);
        need(score && item.at("strict_percent") == *score && item.at("extent") == single.inputs.extent &&
                 item.at("target_bytes") == single.inputs.original.size && item.at("base_bytes") == single.inputs.yours.size,
             "An image row should compare the inputs the single comparison compares", &item);
        need(item.at("extent_confirmed") == d::scored_result(single.result).extent_confirmed &&
                 item.at("state") == state_of(single.result),
             ("The Project row and the Symbol comparison should agree on the size and the state: " + state_of(single.result)).c_str(),
             &item);
        words.insert(item.at("extent").get<std::string>());
    }
    return words;
}
} // namespace

TEST_CASE(an_image_row_scores_what_the_single_comparison_scores)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto words = rows_agree(ready(original, "pipeline"));
    // Your _t is 32 bytes; a name at _t+16 makes the original's window shorter than yours.
    original.data("inner", "_inner", 0x3030);
    for (const auto& word : rows_agree(ready(original, "window"))) words.insert(word);
    need(words == std::set<std::string>{"discovered", "mapped", "from-object", "next-name"},
         "Every extent word should be checked");
}

TEST_CASE(a_static_in_an_object_with_a_module_pairs_a_unique_named_symbol)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
    const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
    project.contributions = {{"code", "unit", text, Rva{0x1010}, 0x10, SectionKind::Code, 1}};
    original.symbol("g").contribution_id = "code";
    original.symbol("dup-2").name = "_dup2";
    const auto root = ready(original, "static");
    const auto objects = root / "objects";
    fs::create_directories(objects);
    fs::copy_file(root / "yours.obj", objects / "yours.obj");
    const auto report = image_report(root, objects);
    const auto& dup = row(report, "_dup");
    need(dup.at("state") != "unpaired" && dup.at("symbol_id") == "dup-1" && dup.at("no_module") == true &&
             dup.at("ownership") == Json{{"finding", "not-owned"}, {"suggested_module", "unit"}},
         "A static should pair the one named symbol with its name that no module owns", &dup);
    const auto& g = row(report, "_g");
    need(!g.contains("no_module") && g.at("module_id") == "unit" && !g.contains("ownership"),
         "An owned symbol compares as before", &g);
}

TEST_CASE(contradictions_are_shown_and_never_resolved)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "contradictions");
    // A COMDAT copy in two objects counts once and has no owner to suggest.
    const auto comdats = root / "comdats";
    fs::create_directories(comdats);
    testing::PdbDiffFixture::write(comdats / "a.obj", only_g(true));
    testing::PdbDiffFixture::write(comdats / "b.obj", only_g(true));
    const auto shared = image_report(root, comdats);
    for (const auto* input : {"a.obj", "b.obj"}) {
        const auto& item = row(shared, "_g", input);
        need(item.at("comdat") == true && item.at("strict_percent") == 100 &&
                 item.at("ownership") == Json{{"finding", "not-owned"}},
             "A COMDAT copy should compare and suggest no owner", &item);
    }
    need(shared.at("summary").at("not_owned") == 1, "A COMDAT copy should count once", &shared.at("summary"));
    // Two objects defining one external name: neither is compared as the current one.
    const auto twice = root / "twice";
    fs::create_directories(twice);
    testing::PdbDiffFixture::write(twice / "a.obj", only_g(false));
    testing::PdbDiffFixture::write(twice / "b.obj", only_g(false));
    const auto both = image_report(root, twice);
    for (const auto* input : {"a.obj", "b.obj"}) {
        const auto& item = row(both, "_g", input);
        need(item.at("state") == "several-objects" && item.at("strict_percent").is_null() &&
                 competition(both, item).at("defined_in") == Json{"a.obj", "b.obj"},
             "Two objects defining one name should be shown, not compared", &item);
    }
    need(both.at("summary").at("several_objects") == 2, "Both definitions should be counted", &both.at("summary"));
}

TEST_CASE(a_comdat_copied_into_two_objects_counts_its_best_copy_once)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // The names list gives _g its size, so the exact copy reads matched.
    original.symbol("g").size = 3;
    const auto root = ready(original, "comdat-copies");
    // The differing copy comes first, so neither the input order nor Coverage's precedence for differing bytes picks it.
    const auto comdats = root / "comdats";
    fs::create_directories(comdats);
    testing::PdbDiffFixture::write(comdats / "a.obj", only_g(true, {0x31, 0xc0, 0xc3}));
    testing::PdbDiffFixture::write(comdats / "b.obj", only_g(true));
    const auto report = image_report(root, comdats);
    const auto& worse = row(report, "_g", "a.obj");
    const auto& best = row(report, "_g", "b.obj");
    need(worse.at("strict_percent").get<double>() < 100 && best.at("strict_percent") == 100,
         "Both copies should keep their rows and their own scores", &report.at("symbols"));
    need(best.at("comdat_representative") == true && !best.contains("count_symbol"), "The best copy should stand for the COMDAT", &best);
    need(worse.at("comdat_representative") == false && worse.at("count_symbol") == false,
         "Another copy should be shown and not counted", &worse);
    const auto& summary = report.at("summary");
    need(summary.at("paired") == 1 && summary.value("differing", 0) == 0 && summary.at("matched") == 1 &&
             summary.at("below_full") == 0 && summary.at("measured").at("functions") == 3 && summary.at("measured").at("functions_exact") == 1 && summary.at("measured").at("code_bytes") == 29 &&
             summary.at("effective_states").value("differing", 0) == 0,
         "The COMDAT should count once, by its best copy", &summary);
    const auto rva = best.at("captured_target_rva").get<std::uint64_t>();
    bool covered = false;
    for (const auto& range : report.at("overview"))
        if (range.at("rva").get<std::uint64_t>() <= rva && rva < range.at("rva").get<std::uint64_t>() + range.at("size").get<std::uint64_t>()) {
            need(range.at("state") == "matched", "Coverage should show the best copy's bytes", &range);
            covered = true;
        }
    need(covered, "The COMDAT should be in Coverage", &report.at("overview"));
    // The findings, and the command line's exit status that follows from them, count the best copy only.
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    d::ImageModeOptions options;
    options.rebuilt_root = comdats;
    need(d::image_mode_report(model, image, options).findings == 0, "Another copy of a COMDAT should not be a finding");
    diffzilla::test::TempDir cli_scratch;
    const auto cli = diffzilla::spec::run_cli(cli_scratch, {"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
                                                            "--mode", "image", "--rebuilt-root", comdats.string()});
    need(cli.status == 0, "The command line should find nothing to report: " + cli.output.substr(0, 3000));
}

namespace {
// A folder holding the given objects, by file name.
fs::path folder(const fs::path& root, std::string_view name, std::initializer_list<std::pair<const char*, std::vector<std::byte>>> objects)
{
    const auto where = root / name;
    fs::create_directories(where);
    for (const auto& [file, bytes] : objects) testing::PdbDiffFixture::write(where / file, bytes);
    return where;
}
// An object defining one function, `xor eax,eax; ret`, under this name and storage class.
std::vector<std::byte> one_function(const std::string& name, std::uint8_t storage = external)
{
    return coff({{".text", body({0x33, 0xc0, 0xc3}), text_flags, {}}},
                {{".text", 0, 1, static_symbol}, {name, 0, 1, storage, function_type}});
}
// An object defining one int of data, 0x61, under this name and storage class.
std::vector<std::byte> one_int(const std::string& name, std::uint8_t storage)
{
    Bytes data;
    data.u(0x61, 4);
    return coff({{".data", data, data_flags, {}}}, {{".data", 0, 1, static_symbol}, {name, 0, 1, storage}});
}
std::vector<const Json*> rows_named(const Json& report, std::string_view name)
{
    std::vector<const Json*> out;
    for (const auto& item : report.at("symbols"))
        if (item.at("name").get_ref<const std::string&>() == name) out.push_back(&item);
    return out;
}
} // namespace

TEST_CASE(an_anonymous_namespace_hash_never_pairs_a_symbol_no_module_owns)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.symbol("g").name = "?Check@?A0x1234abcd@@YAXXZ";
    const auto root = ready(original, "anonymous");
    const auto report = image_report(root, folder(root, "objects", {{"a.obj", one_function("?Check@?A0xABCD9876@@YAXXZ")}}));
    const auto& item = row(report, "?Check@?A0xABCD9876@@YAXXZ");
    need(item.at("state") == "unpaired" && item.at("pairing_rule").is_null(),
         "Another build's anonymous namespace should not pair a symbol no module owns", &item);
}

TEST_CASE(a_static_never_pairs_an_external_and_competing_statics_stay_unresolved)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.symbol("dup-2").name = "_dup2";
    const auto root = ready(original, "binding");
    // _g is external in the original; your object's _g is a static.
    const auto statics = image_report(root, folder(root, "static", {{"a.obj", one_function("_g", static_symbol)}}));
    need(row(statics, "_g").at("state") == "unpaired", "A static should not pair an original external", &row(statics, "_g"));
    need(row(statics, "_g").at("diagnostics") == Json::array({"Your definition with this name is a static, and the mapping's is external, "
         "so the name alone does not pair them", "No pair. Nothing in your objects refers to it."}),
         "The row of the static does not say why it has no pair", &row(statics, "_g"));
    bool refused = false;
    try {
        (void)compare_object(root, one_function("_g", static_symbol), "_g");
    } catch (const d::MissingRebuiltDefinition&) {
        refused = true;
    }
    need(refused, "The single comparison should not pair a static with an original external either");
    // _dup is a static in the original; two objects each define a static _dup, and neither is the current one.
    const auto two = image_report(root, folder(root, "two", {{"a.obj", one_int("_dup", static_symbol)}, {"b.obj", one_int("_dup", static_symbol)}}));
    for (const auto* item : rows_named(two, "_dup"))
        need(item->at("state") == "several-objects" && item->at("strict_percent").is_null(),
             "Two unsaved statics competing for one original should stay unresolved", item);
    need(rows_named(two, "_dup").size() == 2 && two.at("summary").at("several_objects") == 2, "Both statics should be counted",
         &two.at("summary"));
    // One static on its own still pairs.
    const auto one = image_report(root, folder(root, "one", {{"a.obj", one_int("_dup", static_symbol)}}));
    need(row(one, "_dup").at("symbol_id") == "dup-1" && row(one, "_dup").at("strict_percent") == 100,
         "A static alone should pair the original static", &row(one, "_dup"));
}

TEST_CASE(every_competing_definition_counts_with_its_own_identity)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "identities");
    // Two members of one library define _g: they compete as two objects would.
    const auto library = image_report(root, folder(root, "library", {{"two.lib", testing::diff_archive_fixture(only_g(false))}}));
    const auto members = rows_named(library, "_g");
    const auto& places = library.at("competitions").front().at("defined_in");
    need(places.size() == 2 && places.front().get<std::string>().find("two.lib(very-long-duplicate-member.obj)") != std::string::npos,
         "Each competing archive member must be named as archive(member)", &places);
    need(members.size() == 2, "Both members should have a row", &library.at("symbols"));
    for (const auto* item : members)
        need(item->at("state") == "several-objects" && competition(library, *item).at("definitions").size() == 2,
             "Library members defining one name should compete", item);
    // A name the original doesn't have is not a name no module owns: two objects defining it report as before.
    const auto absent = image_report(root, folder(root, "absent", {{"a.obj", one_function("_zz")}, {"b.obj", one_function("_zz")}}));
    need(rows_named(absent, "_zz").size() == 2, "Both definitions should have a row", &absent.at("symbols"));
    for (const auto* item : rows_named(absent, "_zz"))
        need(item->at("state") == "unpaired" && !item->contains("competition") && !absent.contains("competitions"),
             "Two objects defining a name the original lacks should report as before", item);
    // One object defining _g twice is two definitions.
    const auto twice = coff({{".text", body({0x33, 0xc0, 0xc3, 0x33, 0xc0, 0xc3}), text_flags, {}}},
                            {{".text", 0, 1, static_symbol}, {"_g", 0, 1, external, function_type}, {"_g", 3, 1, external, function_type}});
    const auto repeated = image_report(root, folder(root, "repeated", {{"a.obj", twice}}));
    for (const auto* item : rows_named(repeated, "_g"))
        need(item->at("state") == "several-objects" && competition(repeated, *item).at("definitions").size() == 2,
             "Two definitions in one object should both count", item);
}

namespace {
// The module "unit" (or the given ID) names the object at `object` and owns _g. The objects folder is
// "objects" inside the project, and the given pairs and masks rows are saved.
void with_module(Original& original, const char* module, const char* object, std::string pairs, std::string masks = {})
{
    auto& project = original.project;
    project.modules = {{module, "Unit", object, "modules/unit.toml"}};
    const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
    project.contributions = {{"code", module, text, Rva{0x1010}, 0x10, SectionKind::Code, 1}};
    original.symbol("g").contribution_id = "code";
    DiffConfiguration::Files files{{"diff.toml", std::string("schema_version = 1\nrebuilt_root = \"objects\"\n") +
                                                     (masks.empty() ? "" : "[masks]\nenabled = true\n")}};
    if (!pairs.empty()) files["diff/pairs.csv"] = "id,unit,target,base_symbol\n" + pairs;
    if (!masks.empty()) {
        const std::string header = "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n";
        std::size_t start = 0, part = 0;
        while (start < masks.size()) {
            auto end = masks.find('\n', std::min(start + 400000, masks.size()));
            end = end == std::string::npos ? masks.size() : end + 1;
            files[part ? "diff/masks-" + std::to_string(part) + ".csv" : "diff/masks.csv"] = header + masks.substr(start, end - start);
            start = end;
            ++part;
        }
    }
    project.diff_configuration = parse_diff_configuration(files);
}
fs::path objects_of(const fs::path& root, std::initializer_list<std::pair<const char*, std::vector<std::byte>>> objects)
{
    const auto where = root / "project" / "objects";
    fs::remove_all(where);
    fs::create_directories(where);
    for (const auto& [file, bytes] : objects) testing::PdbDiffFixture::write(where / file, bytes);
    return where;
}
} // namespace

// Layout settlement keeps two rules. For a symbol a module owns, the image layout pass settles a size as it did
// before symbols with no module were compared: here your _g ends with its section, the original's end is found,
// and int3 fill up to _h settles it. For the same _g with no module it settles only what the comparison's own
// size rule may settle (U3), so two guesses never confirm, and the row agrees with its Symbol comparison.
TEST_CASE(layout_settles_an_owned_size_as_before_and_never_two_guesses_with_no_module)
{
    diffzilla::test::TempDir scratch;
    const auto guesses = [](const Json& item) {
        return !d::size_rule_applies(static_cast<d::ExtentSource>(item.at("target_extent_source").get<int>()),
                                     static_cast<d::ExtentSource>(item.at("base_extent_source").get<int>()));
    };
    Original owned(scratch.path() / "owned");
    with_module(owned, "unit", "a.obj", {});
    const auto owned_root = owned.save("layout");
    const auto settled = image_report(owned_root, objects_of(owned_root, {{"a.obj", only_g(false)}}));
    const auto& g = row(settled, "_g");
    need(!g.contains("no_module") && g.at("module_id") == "unit" && guesses(g), "The fixture should compare an owned _g by two guesses", &g);
    need(g.value("extent_settled_by_layout", false) && g.at("extent_confirmed") == true && g.at("state") == "matched" &&
             settled.at("summary").at("sizes_settled_by_layout") == 1,
         "The layout should settle the size of a symbol a module owns as before", &g);
    Original loose(scratch.path() / "loose");
    const auto loose_root = loose.save("layout");
    const auto unsettled = image_report(loose_root, folder(loose_root, "objects", {{"a.obj", only_g(false)}}));
    const auto& alone = row(unsettled, "_g");
    need(alone.at("no_module") == true && guesses(alone), "The fixture should compare _g with no module by two guesses", &alone);
    need(!alone.value("extent_settled_by_layout", false) && alone.at("extent_confirmed") == false &&
             alone.at("state") == "bytes-match" && alone.at("state") != "matched" &&
             alone.at("base_extent_source") == static_cast<int>(d::ExtentSource::Inferred) && alone.at("strict_percent") == 100,
         "The layout should never settle two guesses for a symbol no module owns", &alone);
}

TEST_CASE(both_comparisons_key_an_object_by_one_rule)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // Your object has the module "unit", which owns _g but not yet _f. A pair saved under the unit gives _f your _h.
    with_module(original, "unit", "yours.obj", "\"saved\",\"unit\",\"f\",\"_h\"\n");
    const auto root = original.save("keys");
    const auto objects = objects_of(root, {{"yours.obj", your_object()}});
    const auto f = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (objects / "yours.obj").string()});
    need(f.at("unit_id") == "unit" && f.at("object_key").is_null() && f.at("base_name") == "_h",
         "The single comparison should use the unit of an object that has one", &f);
    const auto report = image_report(root, objects);
    need(row(report, "_h").at("symbol_id") == "f" && row(report, "_h").at("pairing_rule") == "saved",
         "Image mode should apply the same saved pair", &row(report, "_h"));
    // With no objects folder, two objects of one file name keep their folders apart.
    original.project.diff_configuration = {};
    const auto loose = original.save("loose");
    fs::create_directories(loose / "a");
    fs::create_directories(loose / "b");
    testing::PdbDiffFixture::write(loose / "a" / "yours.obj", your_object());
    testing::PdbDiffFixture::write(loose / "b" / "yours.obj", your_object());
    const auto a = cli_json(scratch, loose, {"--symbol", "_t", "--rebuilt-object", (loose / "a" / "yours.obj").string()});
    const auto b = cli_json(scratch, loose, {"--symbol", "_t", "--rebuilt-object", (loose / "b" / "yours.obj").string()});
    need(a.at("object_key").is_string() && b.at("object_key").is_string() && a.at("object_key") != b.at("object_key"),
         "Objects in two folders should have two keys", &a);
}

TEST_CASE(an_object_key_never_meets_a_unit_of_that_id)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // An older project whose module is called "object:loose.obj" and names other.obj, with a pair saved under it.
    with_module(original, "object:loose.obj", "other.obj", "\"saved\",\"object:loose.obj\",\"f\",\"_h\"\n");
    const auto root = original.save("collision");
    const auto loose = image_report(root, objects_of(root, {{"loose.obj", your_object()}}));
    need(!row(loose, "_h").contains("saved_pair") && row(loose, "_h").at("symbol_id") == "h",
         "An object with no module should not borrow a unit's saved pair", &row(loose, "_h"));
    const auto other = image_report(root, objects_of(root, {{"other.obj", your_object()}}));
    need(row(other, "_h").contains("saved_pair") && row(other, "_h").at("symbol_id") == "f",
         "The unit should keep its saved pair", &row(other, "_h"));
    const auto single = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "project" / "objects" / "other.obj").string()});
    need(single.at("unit_id") == "object:loose.obj" && single.at("base_name") == "_h", "The single comparison should keep it too", &single);
}

TEST_CASE(a_mask_of_an_object_with_no_module_anchors_every_alias)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // _b is another name for _gArr's address. Your _gArr and _b are one allocation whose first int differs, and a
    // mask kept under your object's key leaves those bytes out, anchored to _b.
    original.data("b", "_b", 0x3000, 16);
    const auto image_sha = parse_pe(original.bytes).sha256();
    with_module(original, "unit", "unit.obj", {},
                "\"m1\",\"" + image_sha + "\",\"object:yours.obj\",\"symbol\",\"b\",\"0\",\"4\",\"base\",\"compiler-junk\",\"Left out\",\"\",\"false\"\n");
    const auto root = original.save("aliases");
    Bytes data;
    data.u(0x11, 4);
    for (unsigned n = 1; n < 4; ++n) data.u(0x10 * (n + 1), 4);
    const auto aliases = coff({{".data", data, data_flags, {}}},
                              {{".data", 0, 1, static_symbol}, {"_gArr", 0, 1, external}, {"_b", 0, 1, external}});
    const auto report = image_report(root, objects_of(root, {{"yours.obj", aliases}}));
    for (const auto* name : {"_b", "_gArr"}) {
        const auto& item = row(report, name);
        need(item.at("strict_percent") < 100 && item.at("effective_strict_percent") == 100,
             "The mask should leave the differing int out of both aliases' scores", &item);
        // The single comparison finds the same anchors, so the mask applies there too.
        const auto single = cli_json(scratch, root, {"--symbol", name, "--rebuilt-object", (root / "project" / "objects" / "yours.obj").string()});
        need(single.at("strict_percent") < 100 && single.at("effective_strict_percent") == 100,
             "The single comparison should leave the differing int out as the folder run does", &single);
    }
}

TEST_CASE(decisions_kept_for_an_object_that_now_has_a_module_are_reported)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    // A pair saved under the object's key, before its module "unit" named it.
    with_module(original, "unit", "yours.obj", "\"kept\",\"object:yours.obj\",\"f\",\"_h\"\n");
    const auto root = original.save("stranded");
    const auto objects = objects_of(root, {{"yours.obj", your_object()}});
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    const auto result = d::image_mode_report(model, image, options);
    const auto report = Json::parse(result.json);
    need(report.at("summary").at("stranded_object_decisions") == 1 && report.at("stranded_object_decisions").size() == 1 &&
             report.at("stranded_object_decisions").at(0).at("name") == "_h" &&
             report.at("stranded_object_decisions").at(0).at("kind") == "pair",
         "A pair kept under the object's key should be reported once it no longer applies", &report.at("summary"));
    need(result.text.find("_h") != std::string::npos, "The text report should name it");
    need(!row(report, "_h").contains("saved_pair"), "It should not apply", &row(report, "_h"));
    const auto f = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (objects / "yours.obj").string()});
    need(f.at("stranded_object_decisions").size() == 1, "The single comparison should report it too", &f);
    // The text the command line prints by default says so too, and so does a comparison of a name a module owns.
    const auto text = [&](std::string_view symbol) {
        return diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
                                                  "--symbol", std::string(symbol), "--rebuilt-object", (objects / "yours.obj").string()})
            .output;
    };
    for (const auto* symbol : {"_f", "_g"}) {
        const auto output = text(symbol);
        need(output.find("no longer apply: _h") != std::string::npos,
             "The text should name the decision that no longer applies: " + output.substr(0, 2000));
    }
    const auto g = cli_json(scratch, root, {"--symbol", "_g", "--rebuilt-object", (objects / "yours.obj").string()});
    need(g.at("unit_id") == "unit" && g.at("stranded_object_decisions").size() == 1,
         "A comparison of a name a module owns should report it too", &g);
    testing::PdbDiffFixture::write(root / "elsewhere.obj", your_object());
    const auto elsewhere_key = d::object_decision_key(model, (original.directory / "explicit" / "elsewhere.obj").generic_string());
    auto files = original.project.diff_configuration.files();
    files["diff/pairs.csv"] += "elsewhere," + *elsewhere_key + ",f,_h\n";
    original.project.diff_configuration = parse_diff_configuration(files);
    const auto explicit_root = original.save("explicit");
    testing::PdbDiffFixture::write(explicit_root / "elsewhere.obj", your_object());
    const auto explicit_unit = cli_json(scratch, explicit_root, {"--symbol", "_g", "--unit", "unit", "--rebuilt-object", (explicit_root / "elsewhere.obj").string()});
    need(explicit_unit.contains("stranded_object_decisions") && explicit_unit.at("stranded_object_decisions").size() == 1,
         "The actually resolved unit must expose stranded decisions for an explicit object", &explicit_unit);

}

// The single comparison finds an object's unit as the folder run does: by its path below the objects folder, which
// is the project folder when none is set, and for a library's member by the library module that names it. Both
// then apply the pair saved under that unit.
TEST_CASE(both_comparisons_find_an_objects_unit_alike)
{
    diffzilla::test::TempDir scratch;
    const std::string pairs = "id,unit,target,base_symbol\n\"saved\",\"unit\",\"f\",\"_h\"\n";
    Original loose(scratch.path() / "loose");
    with_module(loose, "unit", "yours.obj", {});
    loose.project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version = 1\n"}, {"diff/pairs.csv", pairs}});
    const auto root = loose.save("loose");
    testing::PdbDiffFixture::write(root / "project" / "yours.obj", your_object());
    const auto single = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "project" / "yours.obj").string()});
    need(single.at("unit_id") == "unit" && single.at("object_key").is_null() && single.at("base_name") == "_h",
         "With no objects folder, the single comparison should find the unit below the project folder", &single);
    const auto folder_run = image_report(root, root / "project");
    need(row(folder_run, "_h").at("symbol_id") == "f" && row(folder_run, "_h").at("pairing_rule") == "saved",
         "The folder run should apply the same saved pair", &row(folder_run, "_h"));
    // A library's member: the library module names it, and its unit keeps the pair.
    Original library(scratch.path() / "library");
    with_module(library, "unit", "yours.obj", pairs.substr(pairs.find('\n') + 1));
    auto& project = library.project;
    project.schema_version = 3;
    project.required_features["library-modules"] = 1;
    project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
                             {{"source", "Synthetic library", parse_pe(library.bytes).sha256(), "1"}}},
                            {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
                             {{"library", "library-module-v1", "unit", "source", "1",
                               R"({"version":1,"archive":"VENDOR.LIB","member":"name:yours.obj"})"}}}};
    const auto library_root = library.save("library");
    std::vector<std::byte> archive;
    for (const char c : std::string_view("!<arch>\n")) archive.push_back(std::byte(c));
    testing::archive_append(archive, "yours.obj/", your_object());
    const auto objects = objects_of(library_root, {{"VENDOR.LIB", archive}});
    const auto member = cli_json(scratch, library_root, {"--symbol", "_f", "--rebuilt-object", (objects / "VENDOR.LIB").string(),
                                                         "--archive-member", "yours.obj"});
    need(member.at("unit_id") == "unit" && member.at("object_key").is_null() && member.at("base_name") == "_h",
         "The single comparison should find a library member's unit", &member);
    const auto members = image_report(library_root, objects);
    need(row(members, "_h").at("symbol_id") == "f" && row(members, "_h").at("pairing_rule") == "saved",
         "The folder run should apply the same saved pair to the member", &row(members, "_h"));
    fs::create_directories(objects / "a");
    fs::create_directories(objects / "b");
    fs::rename(objects / "VENDOR.LIB", objects / "a" / "VENDOR.LIB");
    testing::PdbDiffFixture::write(objects / "b" / "VENDOR.LIB", archive);
    const auto ambiguous = cli_json(scratch, library_root, {"--symbol", "_f", "--rebuilt-object", (objects / "a" / "VENDOR.LIB").string(),
                                                            "--archive-member", "yours.obj"});
    need(ambiguous.at("unit_id").is_null() && ambiguous.at("base_name") == "_f",
         "Duplicate archive basenames must not borrow the library unit's saved pair", &ambiguous);
    const auto ambiguous_folder = image_report(library_root, objects);
    for (const auto& input : ambiguous_folder.at("inputs"))
        need(input.at("unit_id").is_null() && input.at("unit_context_ambiguous") == true,
             "The folder and single comparison must leave duplicate containers ambiguous", &input);

}

TEST_CASE(a_name_a_module_owns_compares_as_before_beside_names_no_module_owns)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    // The module still names foo.obj; bar.obj now holds its symbol.
    project.modules = {{"unit", "Unit", "foo.obj", "modules/unit.toml"}};
    const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
    project.contributions = {{"code", "unit", text, Rva{0x1010}, 0x10, SectionKind::Code, 1}};
    original.symbol("g").contribution_id = "code";
    const auto root = ready(original, "renamed");
    const auto renamed = root / "renamed";
    fs::create_directories(renamed);
    testing::PdbDiffFixture::write(renamed / "bar.obj", only_g(false));
    // _g has a module, so it compares as before symbols with no module were compared, though every other name
    // of the mapping has none: paired and scored, with no finding and no state of its own.
    const auto as_before = [](const Json& item) {
        return item.at("symbol_id") == "g" && item.at("module_id") == "unit" && !item.contains("no_module") &&
               !item.contains("ownership") && item.at("state") != "several-objects" && item.at("strict_percent") == 100 && item.at("effective_strict_percent") == 100 &&
               item.at("state") == "matched" && item.at("extent_confirmed") == true;
    };
    const auto moved = image_report(root, renamed);
    need(as_before(row(moved, "_g")), "A name a module owns, found in a renamed object, should compare as before", &row(moved, "_g"));
    need(!moved.at("summary").contains("in_another_module") && !moved.at("summary").contains("several_objects"),
         "Nothing new should be counted for a name a module owns", &moved.at("summary"));
    // A stale foo.obj beside bar.obj compares _g twice, as before. Two objects that define _h, a name no module
    // owns, still compete in the same run.
    testing::PdbDiffFixture::write(renamed / "foo.obj", only_g(false));
    testing::PdbDiffFixture::write(renamed / "h1.obj", one_function("_h"));
    testing::PdbDiffFixture::write(renamed / "h2.obj", one_function("_h"));
    const auto stale = image_report(root, renamed);
    for (const auto* input : {"bar.obj", "foo.obj"})
        need(as_before(row(stale, "_g", input)), "A stale object should compare a name a module owns as before", &row(stale, "_g", input));
    for (const auto* item : rows_named(stale, "_h"))
        need(item->at("state") == "several-objects" && competition(stale, *item).at("defined_in") == Json{"h1.obj", "h2.obj"},
             "Two objects defining a name no module owns should still compete", item);
    need(stale.at("summary").at("several_objects") == 2, "Both definitions of _h should be counted", &stale.at("summary"));
    for (const auto& input : stale.at("inputs"))
        if (input.at("path") == "bar.obj") need(input.at("module_id").is_null(), "No second module is implied");
}

TEST_CASE(no_module_reads_each_object_no_more_than_a_module_does)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    // The module owns _after, which only owned.obj defines; loose.obj has no module.
    project.modules = {{"unit", "Unit", "owned.obj", "modules/unit.toml"}};
    const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; })->id;
    project.contributions = {{"data", "unit", data, Rva{0x3048}, 4, SectionKind::Data, 4}};
    original.symbol("after").contribution_id = "data";
    const auto root = ready(original, "reads");
    const auto objects = root / "objects";
    fs::create_directories(objects);
    Bytes after;
    after.u(0x77, 4);
    testing::PdbDiffFixture::write(objects / "owned.obj",
                                   coff({{".data", after, data_flags, {}}}, {{".data", 0, 1, static_symbol}, {"_after", 0, 1, external}}));
    testing::PdbDiffFixture::write(objects / "loose.obj", your_object(false));
    std::map<std::string, std::size_t> reads;
    {
        ReadCounter counter;
        const auto report = image_report(root, objects);
        need(row(report, "_f").at("no_module") == true && row(report, "_after").at("module_id") == "unit",
             "The fixture should compare one object with a module and one without", &report);
        std::lock_guard lock(ReadCounter::mutex);
        reads = ReadCounter::reads;
    }
    std::cout << "object reads: with a module " << reads["owned.obj"] << ", with no module " << reads["loose.obj"] << '\n';
    need(reads["owned.obj"] >= 1 && reads["loose.obj"] <= reads["owned.obj"],
         "Comparing with no module should read an object no more often than comparing with a module");
}

TEST_CASE(a_fully_owned_project_does_no_new_work)
{
    diffzilla::test::TempDir scratch;
    testing::DiffFixture fixture(scratch.path());
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    options.input_unit = "unit";
    const auto builds = detail::named_index_builds();
    const auto report = Json::parse(d::image_mode_report(model, image, options).json);
    need(detail::named_index_builds() == builds, "A fully owned project should never build the named index");
    need(report.at("summary").at("objects")==Json{{"total",1},{"no_module",0},{"ambiguous",0},{"no_module_paths",Json::array()}},"The glossary object block changed a fully owned fixture");
    auto legacy_report=report;legacy_report["summary"].erase("objects");
    const auto text = legacy_report.dump();
    for (const auto* key : {"no_module", "not_owned", "not-owned", "several_objects", "in_another_module"})
        need(text.find(key) == std::string::npos, "A fully owned report should carry none of the new words");
}

// The same guard on folder runs: every symbol has a module, and the folder holds the module's object alone, with a
// stale copy and a numbered name's object beside it, or under a new name. The fixture has unnamed relocations (_h),
// data sized and unsized, and a numbered name. The expected rows are those the program gave before symbols with no
// module were compared (the batch 8 build), for the mapping alone and with an import slot no module owns: the
// guard is per name, so the slot changes no row of the names a module owns.
TEST_CASE(folder_runs_on_a_fully_owned_mapping_report_as_before)
{
    // Name, then symbol ID, state, strict score, whether the size is confirmed and by what, and the two sizes, as
    // the earlier program reported them for each of the module's objects.
    struct Expected {
        const char* name;
        const char* symbol_id;
        const char* state;
        double strict;
        bool confirmed;
        const char* settled_by;
        unsigned target_bytes, base_bytes;
    };
    static constexpr Expected object_rows[]{
        {".data", nullptr, "unpaired", -1, false, nullptr, 0, 0},
        {"_f", "f", "differing", 98.33333333333333, true, "layout", 15, 15},
        {"_g", "g", "matched", 100, true, "layout", 3, 3},
        {"_h", "h", "differing", 11.153846153846159, false, nullptr, 35, 11},
        {"_gArr", "gArr", "matched", 100, true, "sizes-and-bytes", 16, 16},
        {"_t", "t", "differing", 80, false, nullptr, 40, 32},
        {"_dup", nullptr, "ambiguous", -1, false, nullptr, 0, 0}};
    const auto as_before = [](const Json& report, std::string_view input) {
        std::vector<const Json*> rows;
        for (const auto& item : report.at("symbols"))
            if (item.at("input").get_ref<const std::string&>() == input) rows.push_back(&item);
        need(rows.size() == std::size(object_rows), ("Every definition of " + std::string(input) + " should have its row").c_str(),
             &report.at("symbols"));
        for (std::size_t n = 0; n < rows.size(); ++n) {
            const auto& item = *rows[n];
            const auto& expected = object_rows[n];
            const bool scored = expected.strict >= 0;
            need(item.at("name") == expected.name && item.at("state") == expected.state && item.at("effective_state") == expected.state &&
                     (expected.symbol_id ? item.at("symbol_id") == expected.symbol_id : item.at("symbol_id").is_null()) &&
                     (!scored || (std::abs(item.at("strict_percent").get<double>() - expected.strict) < 1e-9 &&
                                  item.at("extent_confirmed") == expected.confirmed && item.at("target_bytes") == expected.target_bytes &&
                                  item.at("base_bytes") == expected.base_bytes && item.at("pairing_rule") == "exact" &&
                                  (expected.settled_by ? item.at("extent_settled_by") == expected.settled_by
                                                       : !item.contains("extent_settled_by")))),
                 "A row of a name a module owns should read as the earlier program read it", &item);
        }
    };
    const auto summary_is = [](const Json& report, unsigned times, unsigned numbered) {
        const auto& summary = report.at("summary");
        need(summary.at("paired") == 5 * times && summary.at("matched") == 2 * times && summary.at("differing") == 3 * times &&
                 summary.at("unpaired") == times + numbered && summary.at("extent_unconfirmed") == 0 &&
                 summary.at("numbered") == numbered && summary.at("sizes_settled_by_layout") == 2 * times,
             "The totals should read as the earlier program read them", &summary);
    };
    diffzilla::test::TempDir scratch;
    for (const bool slot : {false, true}) {
        Original original(scratch.path() / (slot ? "slot" : "owned"));
        auto& project = original.project;
        project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
        const auto section_at = [&](std::uint32_t rva) {
            return std::ranges::find_if(project.sections, [&](const auto& s) { return s.start.value == rva; })->id;
        };
        project.contributions = {{"code", "unit", section_at(0x1000), Rva{0x1000}, 0x50, SectionKind::Code, 16},
                                 {"data", "unit", section_at(0x3000), Rva{0x3000}, 0x80, SectionKind::Data, 4}};
        for (auto& symbol : project.symbols) symbol.contribution_id = symbol.kind == SymbolKind::Function ? "code" : "data";
        if (slot) original.data("slot", "__imp__GetStdHandle", 0x2060, 4);
        const auto root = ready(original, "owned");
        const auto numbered = coff({{".rdata", body({0x61, 0x62, 0}), 0x40300040, {}}}, {{".rdata", 0, 1, static_symbol}, {"$SG7", 0, 1, static_symbol}});
        const auto run = [&](std::string_view name, std::initializer_list<std::pair<const char*, std::vector<std::byte>>> objects) {
            const auto builds = detail::named_index_builds();
            const auto model = load_project_read_view(root / "project");
            const auto image = load_pe(root / "original.exe");
            d::ImageModeOptions options;
            options.rebuilt_root = folder(root, name, objects);
            const auto report = d::image_mode_report(model, image, options);
            need(detail::named_index_builds() == builds, "A fully owned project should never build the named index");
            auto canonical=Json::parse(report.json);Json no_module_paths=Json::array();
            for(const auto& input:canonical.at("inputs"))if(input.at("path")!="yours.obj")no_module_paths.push_back(input.at("path"));
            need(canonical.at("summary").at("objects")==Json{{"total",objects.size()},{"no_module",no_module_paths.size()},{"ambiguous",0},{"no_module_paths",no_module_paths}},"The glossary object count changed canonical object binding");
            canonical["summary"].erase("objects");const auto legacy_json=canonical.dump();
            for (const auto* word : {"no_module", "not_owned", "not-owned", "several_objects", "several-objects", "in_another_module",
                                     "in-another-module", "defined_in", "competition"})
                need(legacy_json.find(word) == std::string::npos, ("A fully owned folder run should not say " + std::string(word)).c_str());
            for (const auto* line : {"no module owns", "several objects define", "objects that no module names"})
                need(report.text.find(line) == std::string::npos, "A fully owned folder run should add no summary line");
            return Json::parse(report.json);
        };
        const auto alone = run("alone", {{"yours.obj", your_object()}});
        as_before(alone, "yours.obj");
        summary_is(alone, 1, 0);
        const auto stale = run("stale", {{"yours.obj", your_object()}, {"zz-stale.obj", your_object()}, {"strings.obj", numbered}});
        as_before(stale, "yours.obj");
        as_before(stale, "zz-stale.obj");
        const auto& label = row(stale, "$SG7");
        need(label.at("state") == "numbered" && label.at("symbol_id").is_null(), "The numbered name should read as before", &label);
        summary_is(stale, 2, 1);
        const auto renamed = run("renamed", {{"renamed.obj", your_object()}});
        as_before(renamed, "renamed.obj");
        summary_is(renamed, 1, 0);
    }
}
namespace {
std::string section_at(const Project& project, std::uint32_t rva)
{
    return std::ranges::find_if(project.sections, [&](const auto& s) { return s.start.value == rva; })->id;
}
// The objects folder is "objects" inside the project; the given pairs and masks rows are saved.
void decisions(Project& project, std::string pairs = {}, std::string masks = {})
{
    DiffConfiguration::Files files{{"diff.toml", std::string("schema_version = 1\nrebuilt_root = \"objects\"\n") +
                                                     (masks.empty() ? "" : "[masks]\nenabled = true\n")}};
    if (!pairs.empty()) files["diff/pairs.csv"] = "id,unit,target,base_symbol\n" + pairs;
    if (!masks.empty()) {
        const std::string header = "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n";
        std::size_t start = 0, part = 0;
        while (start < masks.size()) {
            auto end = masks.find('\n', std::min(start + 400000, masks.size()));
            end = end == std::string::npos ? masks.size() : end + 1;
            files[part ? "diff/masks-" + std::to_string(part) + ".csv" : "diff/masks.csv"] = header + masks.substr(start, end - start);
            start = end;
            ++part;
        }
    }
    project.diff_configuration = parse_diff_configuration(files);
}
} // namespace

// Module "a" owns one _dup and the other _dup has no module, so a module owns the name: module b's object, whose
// static _dup its own module does not own, has no pair, and the command line does not compare the copy with no
// module. The expected values are those of the program before symbols with no module were compared.
TEST_CASE(a_name_a_module_owns_once_compares_as_before_beside_a_copy_with_no_module)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    project.contributions = {{"adata", "a", section_at(project, 0x3000), Rva{0x3060}, 4, SectionKind::Data, 4},
                             {"bcode", "b", section_at(project, 0x1000), Rva{0x1010}, 0x10, SectionKind::Code, 1}};
    original.symbol("dup-1").contribution_id = "adata";
    original.symbol("g").contribution_id = "bcode";
    decisions(project);
    const auto root = original.save("mixed");
    const auto objects = objects_of(root, {{"b.obj", one_int("_dup", static_symbol)}});
    const auto report = image_report(root, objects);
    const auto& dup = row(report, "_dup");
    need(dup.at("state") == "unpaired" && dup.at("symbol_id").is_null() && dup.at("pairing_rule").is_null() &&
             !dup.contains("no_module") && !dup.contains("ownership"),
         "A static whose own module does not own its name should have no pair, as before", &dup);
    need(!report.at("summary").contains("not_owned"), "Nothing should be counted as having no module", &report.at("summary"));
    const auto single = diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
                                                           "--symbol", "dup-2", "--rebuilt-object", (objects / "b.obj").string(),
                                                           "--format", "json"});
    need(single.status == 1 && single.output.find("No allocated mapped symbol for this selection") != std::string::npos,
         "The command line should not compare the copy with no module: " + single.output.substr(0, 2000));
}

// A pair and a mask kept under the key of an object with no module apply to names no module owns only. Here every
// name is the module's but an import slot's: your _f still pairs the module's _f by name, as before.
TEST_CASE(a_decision_kept_for_an_object_never_redirects_a_name_a_module_owns)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1000}, 0x50, SectionKind::Code, 16},
                             {"data", "unit", section_at(project, 0x3000), Rva{0x3000}, 0x80, SectionKind::Data, 4}};
    for (auto& symbol : project.symbols) symbol.contribution_id = symbol.kind == SymbolKind::Function ? "code" : "data";
    original.data("slot", "__imp__Slot", 0x2060, 4);
    const auto image_sha = parse_pe(original.bytes).sha256();
    decisions(project, "\"p1\",\"object:loose.obj\",\"g\",\"_f\"\n",
              "\"m1\",\"" + image_sha + "\",\"object:array.obj\",\"symbol\",\"gArr\",\"0\",\"4\",\"base\",\"compiler-junk\",\"Left out\",\"\",\"false\"\n");
    const auto root = original.save("kept");
    Bytes data;
    data.u(0x11, 4);
    for (unsigned n = 1; n < 4; ++n) data.u(0x10 * (n + 1), 4);
    const auto report = image_report(root, objects_of(root, {{"loose.obj", your_object()},
                                                             {"array.obj", coff({{".data", data, data_flags, {}}},
                                                                                {{".data", 0, 1, static_symbol}, {"_gArr", 0, 1, external}})}}));
    // The values of the program before symbols with no module were compared.
    const auto& f = row(report, "_f", "loose.obj");
    need(f.at("symbol_id") == "f" && f.at("pairing_rule") == "exact" && !f.contains("saved_pair") && f.at("module_id") == "unit" &&
             f.at("state") == "differing" && std::abs(f.at("strict_percent").get<double>() - 98.33333333333333) < 1e-9 &&
             f.at("effective_strict_percent") == f.at("strict_percent") && f.at("extent_confirmed") == true &&
             f.at("target_bytes") == 15 && f.at("base_bytes") == 15 && !f.contains("no_module"),
         "A pair kept for an object should not redirect a name a module owns", &f);
    const auto& array = row(report, "_gArr", "array.obj");
    need(array.at("symbol_id") == "gArr" && array.at("state") == "differing" && array.at("strict_percent") == 93.75 &&
             array.at("effective_strict_percent") == 93.75 && array.at("effective_state") == "differing",
         "A mask kept for an object should not apply to a name a module owns", &array);
    need(report.at("summary").at("observed_references") == 2 && report.at("summary").at("sizes_settled_by_layout") == 2,
         "The totals should read as before", &report.at("summary"));
}

// Your external is never the original's static: a unique static _dup with no module and your external _dup are
// not one symbol, in either comparison.
TEST_CASE(an_external_never_pairs_a_static_no_module_owns)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.symbol("dup-2").name = "_dup2";
    const auto root = original.save("inverse");
    const auto report = image_report(root, folder(root, "objects", {{"a.obj", one_int("_dup", external)}}));
    need(row(report, "_dup").at("state") == "unpaired" && row(report, "_dup").at("pairing_rule").is_null(),
         "An external should not pair an original static", &row(report, "_dup"));
    need(row(report, "_dup").at("diagnostics").at(0) == "Your definition with this name is external, and the mapping's is a static, "
         "so the name alone does not pair them", "The row of the external does not say why it has no pair", &row(report, "_dup"));
    bool refused = false;
    try {
        (void)compare_object(root, one_int("_dup", external), "_dup");
    } catch (const d::MissingRebuiltDefinition&) {
        refused = true;
    }
    need(refused, "The single comparison should not pair an external with an original static either");
}

// Each of two modules' objects defines _h, which no module owns: the definitions compete although both objects
// have a module.
TEST_CASE(definitions_in_two_modules_objects_of_a_name_no_module_owns_compete)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    project.contributions = {{"acode", "a", section_at(project, 0x1000), Rva{0x1010}, 0x10, SectionKind::Code, 1},
                             {"bcode", "b", section_at(project, 0x1000), Rva{0x1000}, 0x10, SectionKind::Code, 1}};
    original.symbol("g").contribution_id = "acode";
    original.symbol("f").contribution_id = "bcode";
    decisions(project);
    const auto root = original.save("modules");
    const auto report = image_report(root, objects_of(root, {{"a.obj", one_function("_h")}, {"b.obj", one_function("_h")}}));
    for (const auto* item : rows_named(report, "_h"))
        need(item->at("state") == "several-objects" && item->at("strict_percent").is_null() &&
                 competition(report, *item).at("defined_in") == Json{"a.obj", "b.obj"},
             "Two modules' objects defining a name no module owns should compete", item);
    need(rows_named(report, "_h").size() == 2 && report.at("summary").at("several_objects") == 2,
         "Both definitions should be counted", &report.at("summary"));
}

// The names list gives _g no module and 3 bytes; your _g is 3 bytes too, with another first instruction, and int3
// fill follows the original's. The fill is no evidence that differing bytes end where the sizes say: the row's size
// stays unconfirmed, as in its Symbol comparison.
TEST_CASE(layout_never_settles_differing_bytes_with_no_module)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.symbol("g").size = 3;
    const auto root = original.save("differing");
    const auto report = image_report(root, folder(root, "objects", {{"a.obj", only_g(false, {0x31, 0xc0, 0xc3})}}));
    const auto& g = row(report, "_g");
    const auto single = compare_object(root, only_g(false, {0x31, 0xc0, 0xc3}), "_g");
    need(g.at("no_module") == true && g.at("target_bytes") == 3 && g.at("base_bytes") == 3 && g.at("strict_percent").get<double>() < 100,
         "The fixture should compare differing bytes of equal sizes", &g);
    need(!d::scored_result(single.result).extent_confirmed, "The Symbol comparison should leave the size unconfirmed");
    need(g.at("extent_confirmed") == false && !g.value("extent_settled_by_layout", false) && !g.contains("extent_settled_by"),
         "The layout should not settle the size of differing bytes with no module", &g);
}

// One folder run decides once which names no module owns, and the named index it builds keeps that decision.
TEST_CASE(a_folder_run_decides_which_names_no_module_owns_once)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "once");
    const auto objects = folder(root, "objects", {{"yours.obj", your_object()}});
    const auto indexes = detail::named_index_builds();
    const auto decided = detail::name_ownership_builds();
    const auto report = image_report(root, objects);
    need(row(report, "_f").at("no_module") == true && detail::named_index_builds() == indexes + 1,
         "The fixture should compare with no module and build the named index once", &row(report, "_f"));
    need(detail::name_ownership_builds() == decided + 1, "The run should decide which names no module owns once");
}

// A folder run finds each input's own key and the decisions kept under it by one lookup each, however many units
// and decisions the mapping has: the work grows with the records, not with inputs times records.
TEST_CASE(a_folder_run_reads_units_and_decisions_once_for_all_inputs)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    constexpr unsigned count = 120;
    std::string pairs, masks;
    for (unsigned k = 0; k < count; ++k) {
        const auto id = std::to_string(k);
        project.modules.push_back({"m" + id, "M" + id, "m" + id + ".obj", "modules/m" + id + ".toml"});
        pairs += "\"p" + id + "\",\"object:m" + id + ".obj\",\"f\",\"_x" + id + "\"\n";
        pairs += "unit-pair" + id + ",m" + id + ",f,_unused" + id + "\n";
        masks += "\"mask" + id + "\",\"" + parse_pe(original.bytes).sha256() + "\",\"object:m" + id + ".obj\",\"symbol\",\"f\",0,1,base,compiler-junk,Unused,,false\n";
    }
    decisions(project, pairs, masks);
    const auto root = original.save("many");
    const auto objects = root / "project" / "objects";
    fs::create_directories(objects);
    for (unsigned k = 0; k < count; ++k)
        testing::PdbDiffFixture::write(objects / ("m" + std::to_string(k) + ".obj"), one_function("_y" + std::to_string(k)));
    const auto work = d::object_decision_work();
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.dependency_proofs = true;
    options.detail_bytes = 16 * 1024 * 1024;
    unsigned proofs = 0;
    options.input_ready = [&](const auto& update) { need(update.dependencies.known(), "Every input should capture its proof"); ++proofs; };
    const auto report = Json::parse(d::image_mode_report(load_project_read_view(root / "project"), load_pe(root / "original.exe"), options).json);
    need(proofs == count, "Every input should publish a proof");
    const auto read = d::object_decision_work() - work;
    need(report.at("inputs").size() == count && report.at("summary").at("stranded_object_decisions") == 2 * count,
         "Every object should have its module and two decisions kept under its own key", &report.at("summary"));
    std::cout << "unit and decision records read: " << read << '\n';
    need(read <= 8 * (count + count), "Finding keys and decisions should read each record a bounded number of times");
    // Loose inputs also record only their own indexed pair and mask targets.
    project.modules.clear();
    const auto loose_root = original.save("many-loose");
    const auto loose_objects = loose_root / "project" / "objects";
    fs::create_directories(loose_objects);
    for (unsigned k = 0; k < count; ++k)
        testing::PdbDiffFixture::write(loose_objects / ("m" + std::to_string(k) + ".obj"), one_function("_y" + std::to_string(k)));
    options.rebuilt_root = loose_objects;
    proofs = 0;
    const auto loose_work = d::object_decision_work();
    (void)d::image_mode_report(load_project_read_view(loose_root / "project"), load_pe(loose_root / "original.exe"), options);
    const auto loose_read = d::object_decision_work() - loose_work;
    std::cout << "loose-input proof decision records read: " << loose_read << '\n';
    need(proofs == count && loose_read <= 8 * (count + count), "Loose-input proofs must not rescan other keys' decisions");
}

// Many objects defining one name no module owns are one group of definitions, listed once and named by each of
// their rows, so the report grows with the definitions and not with their square.
TEST_CASE(competing_definitions_are_listed_once_for_all_their_rows)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = original.save("crowd");
    constexpr unsigned count = 40;
    const auto where = root / "crowd";
    fs::create_directories(where);
    for (unsigned k = 0; k < count; ++k)
        testing::PdbDiffFixture::write(where / ("c" + std::to_string(100 + k) + ".obj"), one_function("_h"));
    const auto report = image_report(root, where);
    need(rows_named(report, "_h").size() == count, "Every object should have a row", &report.at("summary"));
    std::size_t listed = 0;
    for (const auto& item : report.at("symbols")) {
        need(item.at("state") == "several-objects", "Every definition should compete", &item);
        const auto& group = competition(report, item);
        need(group.at("definitions").size() == count, "Every row must resolve its full group", &item);
        unsigned references = 0;
        for (const auto& definition : group.at("definitions"))
            references += definition.at("input") == item.at("input") && definition.at("member_identity") == item.at("member_identity") &&
                          definition.at("base_symbol_index") == item.at("base_symbol_index");
        need(references == 1, "Every row must resolve exactly its own definition", &item);
        if (item.contains("definitions")) listed += item.at("definitions").size();
    }
    if (report.contains("competitions"))
        for (const auto& group : report.at("competitions")) listed += group.at("definitions").size();
    need(listed == count, "Each competing definition should be listed once");
}

// The scale receipt: image mode over 30,000 functions in 30 objects, with names only against fully owned.
// Budget, written down before coding: names only takes at most 1.5 times as long as fully owned.
int benchmark()
{
    using Clock = std::chrono::steady_clock;
    constexpr unsigned object_count = 30, per_object = 1000, functions = object_count * per_object;
    constexpr std::uint32_t code_rva = 0x3000, raw = 0x800, code_size = (functions * 16 + 0xfff) & ~0xfffu;
    diffzilla::test::TempDir scratch;
    testing::SyntheticPe shape;
    shape.imports = false;
    shape.declare_table = false;
    auto bytes = shape.build();
    bytes.resize(raw + code_size, std::byte{0xcc});
    testing::put_section(bytes, 2, ".code", code_rva, code_size, raw, code_size, 0x60000020);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, code_rva + code_size);
    const auto function_bytes = [](unsigned n) {
        auto out = body({0xb8, n & 255, (n >> 8) & 255, (n >> 16) & 255, n >> 24, 0xc3});
        out.resize(16, std::byte{0xcc});
        return out;
    };
    for (unsigned n = 0; n < functions; ++n) {
        const auto code = function_bytes(n);
        std::ranges::copy(code, bytes.begin() + raw + 16 * n);
    }
    const auto objects = scratch.path() / "objects";
    fs::create_directories(objects);
    for (unsigned k = 0; k < object_count; ++k) {
        Bytes text;
        std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}};
        for (unsigned i = 0; i < per_object; ++i) {
            const auto n = k * per_object + i;
            const auto code = function_bytes(n);
            text.insert(text.end(), code.begin(), code.end());
            symbols.push_back({"_fn" + std::to_string(n), 16 * i, 1, external, function_type});
        }
        testing::PdbDiffFixture::write(objects / ("m" + std::to_string(k) + ".obj"), coff({{".text", text, text_flags, {}}}, symbols));
    }
    std::uintmax_t total_object_bytes = 0;
    for (const auto& file : fs::directory_iterator(objects)) total_object_bytes += file.file_size();
    const auto image_path = scratch.path() / "original.exe";
    testing::PdbDiffFixture::write(image_path, bytes);
    const auto image = load_pe(image_path);
    const auto make = [&](bool owned) {
        auto project = create_project(image, owned ? "Owned scale" : "Names scale", "original.exe");
        const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == code_rva; })->id;
        for (unsigned k = 0; k < object_count && owned; ++k) {
            const auto id = std::to_string(k);
            project.modules.push_back({"m" + id, "M" + id, "m" + id + ".obj", "modules/m" + id + ".toml"});
            project.contributions.push_back({"c" + id, "m" + id, section, Rva{code_rva + k * per_object * 16}, per_object * 16,
                                             SectionKind::Code, 16});
        }
        for (unsigned n = 0; n < functions; ++n)
            project.symbols.push_back({"fn" + std::to_string(n), "_fn" + std::to_string(n), {},
                                       owned ? "c" + std::to_string(n / per_object) : std::string{}, Rva{code_rva + 16 * n},
                                       SymbolBinding::External, SymbolKind::Function, {}});
        const auto root = scratch.path() / (owned ? "owned" : "names");
        save_project_new(project, root);
        return root;
    };
    const auto owned_root = make(true), names_root = make(false);
    const auto run = [&](const fs::path& root, Json& last) {
        // A fresh load is a new revision, so every sample builds its own named index.
        const auto model = load_project_read_view(root);
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.locate = false;
        const auto start = Clock::now();
        last = Json::parse(d::image_mode_report(model, image, options).json);
        return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    };
    std::vector<double> owned_ms, names_ms;
    Json owned_report, names_report;
    for (unsigned sample = 0; sample < 3; ++sample) {
        owned_ms.push_back(run(owned_root, owned_report));
        names_ms.push_back(run(names_root, names_report));
    }
    std::ranges::sort(owned_ms);
    std::ranges::sort(names_ms);
    const auto& owned_summary = owned_report.at("summary");
    const auto& names_summary = names_report.at("summary");
    const bool rows_ok = owned_summary.at("paired") == functions && names_summary.at("paired") == functions &&
                         names_summary.at("not_owned") == functions && names_summary.at("incomplete") == 0 &&
                         owned_summary.at("differing") == 0 && names_summary.at("differing") == 0;
    const double ratio = names_ms[1] / owned_ms[1];
#ifdef NDEBUG
    const bool gated = true;
#else
    const bool gated = false;
#endif
    const bool passed = rows_ok && (!gated || ratio <= 1.5);
    const Json receipt{{"case", "names-only-30k"},
                       {"functions", functions},
                       {"objects", object_count},
                       {"total_object_bytes", total_object_bytes},
                       {"owned_ms", owned_ms},
                       {"names_only_ms", names_ms},
                       {"median_ratio", ratio},
                       {"budget_ratio", 1.5},
                       {"names_only_us_per_function", names_ms[1] * 1000 / functions},
                       {"owned_summary", owned_summary},
                       {"names_only_summary", names_summary},
                       {"gate_active", gated},
                       {"passed", passed}};
    std::cout << receipt.dump(2) << '\n';
    return passed ? 0 : 1;
}

int main(int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--benchmark") {
        try {
            return benchmark();
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return diffzilla::test::run(argc, argv);
}

TEST_CASE(bytes_match_in_a_folder_run)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "matching-size-unknown");
    testing::PdbDiffFixture::write(root / "yours.obj", stated_t(8));
    const auto objects = root / "objects";
    fs::create_directories(objects);
    fs::copy_file(root / "yours.obj", objects / "yours.obj");
    const auto report = image_report(root, objects);
    need(row(report, "_t").at("state") == "bytes-match" && report.at("summary").value("bytes_match", 0) == 1,
         "The folder run should count matching bytes with an unknown original size separately", &report);
}
void bytes_match_cli_check(bool as_json)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "matching-size-unknown-cli");
    testing::PdbDiffFixture::write(root / "yours.obj", stated_t(8));
    const std::vector<std::string> arguments{"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
                                             "--rebuilt-object", (root / "yours.obj").string(), "--symbol", "_t"};
    auto json_args = arguments;
    json_args.insert(json_args.end(), {"--format", "json"});
    if (as_json) {
        const auto result = diffzilla::spec::run_cli(scratch, json_args);
        const auto json = Json::parse(result.output);
        need(json.value("state", "") == "bytes-match", "CLI JSON should expose bytes-match", &json);
    } else {
        auto text_args = arguments;
        text_args.insert(text_args.end(), {"--format", "text"});
        const auto text = diffzilla::spec::run_cli(scratch, text_args);
        need(text.output.find("bytes match (size unknown)") != std::string::npos,
         "CLI text should explain the bytes match state");
    }
}

TEST_CASE(folder_text_counts_each_pair_once)
{
    diffzilla::test::TempDir scratch; Original original(scratch.path());
    const auto root = ready(original, "folder-counts");
    testing::PdbDiffFixture::write(root / "yours.obj", stated_t(8));
    const auto result = diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
        "--mode", "image", "--rebuilt-object", (root / "yours.obj").string(), "--format", "text"});
    need(result.output.find("bytes match (size unknown),") != std::string::npos,
         "The paired breakdown must include bytes match");
    std::istringstream lines(result.output); std::string heading, paired; std::getline(lines, heading); std::getline(lines, paired);
    const auto begin = paired.find('('), end = paired.find("), ");
    need(begin != std::string::npos && end != std::string::npos, "The paired breakdown should be present");
    const auto parts = paired.substr(begin + 1, end - begin - 1);
    const std::regex count(R"((\d+) [a-z])");
    unsigned sum = 0;
    for (auto at = std::sregex_iterator(parts.begin(), parts.end(), count); at != std::sregex_iterator{}; ++at)
        sum += static_cast<unsigned>(std::stoul((*at)[1].str()));
    need(sum == std::stoul(paired), "Every paired symbol must land in exactly one text count");
    need(result.output.find("No module owns ") != std::string::npos && result.output.find("No module:") == std::string::npos,
         "The No module count should read as a sentence");
    need(result.output.find("No module owns 1 symbol paired by name") != std::string::npos,
         "The No module sentence should use the singular for one symbol");
}

TEST_CASE(bytes_match_in_cli_json) { bytes_match_cli_check(true); }
TEST_CASE(bytes_match_in_cli_text) { bytes_match_cli_check(false); }

TEST_CASE(saved_pairs_leave_external_competition_and_use_the_selected_original)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    project.contributions = {{"code", "a", section_at(project, 0x1000), Rva{0x1010}, 16, SectionKind::Code, 16}};
    original.symbol("g").contribution_id = "code";
    decisions(project, "saved,a,g,_h\n");
    const auto root = original.save("reviewed");
    const auto report = image_report(root, objects_of(root, {{"a.obj", one_function("_h")}, {"b.obj", one_function("_h")}}));
    const auto& a = row(report, "_h", "a.obj");
    const auto& b = row(report, "_h", "b.obj");
    need(a.at("symbol_id") == "g" && a.at("pairing_rule") == "saved" && a.at("module_id") == "a" &&
             a.at("strict_percent") == 100 && !a.contains("no_module") && !a.contains("competition"),
         "A reviewed definition should compare its owned selected original", &a);
    need(b.at("symbol_id") == "h" && std::abs(b.at("strict_percent").get<double>() - 46.666666666666664) < 1e-9 && !b.contains("competition"),
         "The remaining unsaved definition should no longer compete", &b);
}

TEST_CASE(unowned_neighbours_preserve_owned_layout_settlement)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "a.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1010}, 16, SectionKind::Code, 16}};
    original.symbol("g").contribution_id = "code";
    decisions(project);
    const auto root = original.save("layout");
    const auto object = coff({{".text", body({0x31, 0xc0, 0xc3, 0xc3}), text_flags, {}}},
                             {{".text", 0, 1, static_symbol}, {"_g", 0, 1, external, function_type},
                              {"_h", 3, 1, external, function_type}});
    const auto objects = objects_of(root, {{"a.obj", object}});
    const auto report = image_report(root, objects);
    const auto& g = row(report, "_g");
    // Literal values captured with captures/batch8/bin-base, before unowned rows were compared.
    need(g.at("state") == "differing" && g.at("strict_percent") == 97.5 && g.at("target_bytes") == 3 &&
             g.at("base_bytes") == 3 && g.at("extent_confirmed") == true && g.at("extent_settled_by") == "layout" &&
             g.at("fill_bytes") == 13 && !g.contains("layout_finding"),
         "An unowned following row must preserve the earlier owned layout result", &g);
}

namespace {
void valid_competition_references(const Json& report)
{
    for (const auto& item : report.at("symbols")) {
        if (!item.contains("competition")) continue;
        need(item.at("competition").is_string(), "Competition identities must be stable strings", &item);
        const auto& group = competition(report, item);
        unsigned matches = 0;
        for (const auto& definition : group.at("definitions"))
            matches += definition.at("input") == item.at("input") && definition.at("member_identity") == item.at("member_identity") &&
                       definition.at("base_symbol_index") == item.at("base_symbol_index");
        need(matches == 1 && group.at("name") == item.at("name"), "Every row must resolve to its own group definition", &item);
    }
}
}
TEST_CASE(competition_references_survive_progress_and_replay_when_an_earlier_group_disappears)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.symbol("g").name = "_a";
    original.symbol("h").name = "_z";
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "a.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1010}, 16, SectionKind::Code, 16}};
    decisions(project);
    const auto root = original.save("groups");
    const auto objects = objects_of(root, {{"a.obj", one_function("_a")}, {"b.obj", one_function("_a")},
                                         {"y.obj", one_function("_z")}, {"z.obj", one_function("_z")}});
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto before = editor.draft();
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.dependency_proofs = true;
    options.definition_updates = true;
    options.detail_bytes = 16 * 1024 * 1024;
    auto run = d::start_image_analysis(before, load_pe(root / "original.exe"), options, {}, true, 1);
    std::shared_ptr<const d::ImageAnalysisContext> context;
    std::vector<d::ImageInputUpdate> updates;
    unsigned definition_updates = 0;
    while (run.next()) {
        auto step = run.take_step();
        if (step.context) context = step.context;
        if (step.definition) { valid_competition_references(Json::parse(step.definition->json)); ++definition_updates; }
        if (step.input) { valid_competition_references(Json::parse(step.input->json)); updates.push_back(*step.input); }
    }
    need(definition_updates == 4 && updates.size() == 4, "Every definition and input must publish a checked progress manifest");
    const auto report = Json::parse(run.take_report().json);
    valid_competition_references(report);
    SymbolPatch own;
    own.contribution_id = "code";
    need(editor.apply(std::vector<Operation>{SymbolOperation{"g", EditMode::Update, own}}, "Own the earlier name").changed, "Ownership edit failed");
    options.previous_inputs = context->inputs;
    options.reuse_inputs = true;
    auto current = d::start_image_analysis(editor.draft(), load_pe(root / "original.exe"), options, {}, true, 1);
    need(current.next(), "Missing current context");
    const auto captured = current.take_step();
    const auto changes = d::image_revision_changes(before, editor.draft());
    const auto replay = d::replay_image_input(updates.at(2), *context, *captured.context, changes, 1);
    need(replay.has_value(), "Unaffected later competition should replay");
    valid_competition_references(Json::parse(replay->json));
    need(captured.context->competitions && captured.context->competitions->size() == 1 && context->competitions->size() == 2,
         "Captured contexts must carry the current groups");
    auto missing = *captured.context;
    missing.competitions.reset();
    need(!d::replay_image_input(updates.at(2), *context, missing, changes, 1), "Replay accepted an absent referenced group");
    auto changed = *captured.context;
    auto changed_groups = std::make_shared<d::ImageAnalysisContext::CompetitionGroups>(*changed.competitions);
    changed_groups->begin()->second += " ";
    changed.competitions = changed_groups;
    need(!d::replay_image_input(updates.at(2), *context, changed, changes, 1), "Replay accepted a changed referenced group");
    while (current.next()) (void)current.take_step();
    const auto after = Json::parse(current.take_report().json);
    valid_competition_references(after);
    need(row(report, "_z").at("competition") == row(after, "_z").at("competition") &&
             row(after, "_z").at("competition") == row(Json::parse(replay->json), "_z").at("competition"),
         "Removing an earlier group must preserve the surviving identity");
}

TEST_CASE(reporting_masks_do_not_refuse_large_shared_anchor_collections)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    decisions(original.project, {}, "mask," + parse_pe(original.bytes).sha256() + ",,symbol,f,0,1,base,compiler-junk,Unused,,false\n");
    const auto root = original.save("anchors");
    const auto model = load_project_read_view(root / "project");
    const detail::NameOwnership ownership(model);
    for (const bool distinct : {false, true}) {
        std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}, {"_g", 0, 1, external, function_type}};
        auto text = body({0x33, 0xc0, 0xc3});
        text.resize(distinct ? 131077 : 4, std::byte{0xc3});
        for (unsigned k = 0; k < 131073; ++k) symbols.push_back({"_f", distinct ? 3 + k : 3, 1, external, function_type});
        const auto object = coff({{".text", text, text_flags, {}}}, symbols);
        const auto anchors = d::folder_input_mask_anchors(model, ownership, d::parse_coff(object), {}, {}, {}, true);
        need(anchors.size() == (distinct ? 3 : 1), "Shared anchor capture must summarise repeated and ambiguous geometry");
        testing::PdbDiffFixture::write(root / "yours.obj", object);
        const auto report = cli_json(scratch, root, {"--symbol", "_g", "--rebuilt-object", (root / "yours.obj").string()});
        need(report.at("strict_percent") == 100 && report.at("effective_strict_percent") == 100,
             "Unrelated mask anchors must not refuse a single comparison", &report);
        need(report.at("mask_binding").at("base").at("findings").empty(),
             "Unrelated global anchors must not be resolved on this row", &report);
        if (distinct) {
            const auto anchored = cli_json(scratch, root, {"--symbol", "_f", "--base-symbol", "_g",
                                                           "--rebuilt-object", (root / "yours.obj").string()});
            need(anchored.at("mask_binding").at("base").at("findings").at(0).at("state") == "ambiguous-anchor",
                 "Summarising must preserve ambiguous anchors on their own row", &anchored);
        }
    }
}

TEST_CASE(reporting_mask_work_never_refuses_a_large_project)
{
    DiffMask mask;
    mask.id = "reporting";
    mask.image_sha256 = std::string(64, 'a');
    mask.symbol = "f";
    mask.size = 1;
    mask.note = "Synthetic exclusion";
    d::report_detail::MaskRegistry registry(with_diff_mask({}, mask), mask.image_sha256, true);
    for (unsigned k = 0; k < 32000001; ++k) registry.admit(nullptr);
    need(registry.finish({}, nullptr).at("definitions").size() == 1,
         "Mask reporting must not impose a project work-count ceiling");
}

TEST_CASE(reporting_mask_coverage_summarises_large_projects)
{
    DiffMask mask;
    mask.id = "reporting";
    mask.image_sha256 = std::string(64, 'a');
    mask.symbol = "f";
    mask.size = 1;
    mask.note = "Synthetic exclusion";
    d::report_detail::MaskRegistry registry(with_diff_mask({}, mask), mask.image_sha256, true);
    d::ProjectMaskBinding binding;
    binding.target.applied.push_back({mask, {0, 1}});
    d::SymbolInput target;
    target.size = 1;
    for (unsigned parity = 0; parity < 2; ++parity)
        for (unsigned k = 0; k < 100001; ++k) {
            target.address = 0x401000 + 2 * k + parity;
            registry.observe(binding, true, &target, nullptr, {});
        }
    const auto contribution = registry.contribution();
    need(contribution.at("own").size() == 1, "Adjacent and overlapping mask coverage should be summarised once");
    need(registry.finish({}, nullptr).at("resolved_own_target_bytes") == 200002,
         "Summarising mask coverage must preserve every excluded byte");
    d::report_detail::MaskRegistry merged(with_diff_mask({}, mask), mask.image_sha256, true);
    merged.merge(contribution);
    merged.merge(contribution);
    need(merged.finish({}, nullptr).at("resolved_own_target_bytes") == 200002,
         "Merged contributions must preserve union coverage without counting copies twice");
}


TEST_CASE(replay_rejects_a_new_competition_after_an_object_pair_starts_waiting)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.function("g2", "_g", 0x1040, 3);
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "owned.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1020}, 16, SectionKind::Code, 16}};
    decisions(project, "saved,object:a.obj,h,_g\n");
    const auto root = original.save("new-group");
    const auto objects = objects_of(root, {{"a.obj", one_function("_g")}, {"b.obj", one_function("_g")}});
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto before = editor.draft();
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.dependency_proofs = true;
    options.detail_bytes = 16 * 1024 * 1024;
    auto run = d::start_image_analysis(before, load_pe(root / "original.exe"), options, {}, true, 1);
    std::shared_ptr<const d::ImageAnalysisContext> context;
    std::vector<d::ImageInputUpdate> updates;
    while (run.next()) {
        const auto step = run.take_step();
        if (step.context) context = step.context;
        if (step.input) updates.push_back(*step.input);
    }
    const auto old = Json::parse(updates.at(1).json);
    need(row(old, "_g").at("state") == "ambiguous" && updates.at(1).dependencies.known(),
         "The lone unsaved definition must retain an ambiguous result and a proof", &old);
    SymbolPatch own;
    own.contribution_id = "code";
    need(editor.apply(std::vector<Operation>{SymbolOperation{"h", EditMode::Update, own}}, "Own the saved target").changed,
         "Ownership edit failed");
    options.previous_inputs = context->inputs;
    options.reuse_inputs = true;
    auto current = d::start_image_analysis(editor.draft(), load_pe(root / "original.exe"), options, {}, true, 1);
    need(current.next(), "Missing current context");
    const auto captured = current.take_step();
    const auto changes = d::image_revision_changes(before, editor.draft());
    need(updates.at(1).dependencies.advance(changes).has_value(), "The old proof alone should permit reuse of B");
    need(captured.context->competitions && captured.context->competitions->size() == 1,
         "The waiting object pair should form a new competition");
    need(!d::replay_image_input(updates.at(1), *context, *captured.context, changes, 1),
         "Replay must reject a new competition missing from the old header");
    while (current.next()) (void)current.take_step();
    const auto report = Json::parse(current.take_report().json);
    valid_competition_references(report);
    need(row(report, "_g", "b.obj").at("state") == "several-objects", "B must now compete", &report);
}

TEST_CASE(unrelated_masks_over_the_old_count_limit_preserve_both_comparisons)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    with_module(original, "unit", "yours.obj", {});
    original.project.modules.push_back({"elsewhere", "Elsewhere", "elsewhere.obj", "modules/elsewhere.toml"});
    const auto plain_root = original.save("without-masks");
    const auto plain_objects = objects_of(plain_root, {{"yours.obj", your_object()}});
    const auto plain = image_report(plain_root, plain_objects);
    const auto plain_single = cli_json(scratch, plain_root, {"--symbol", "_g", "--rebuilt-object", (plain_objects / "yours.obj").string()});
    const auto sha = parse_pe(original.bytes).sha256();
    std::string masks;
    for (unsigned k = 0; k < 65537; ++k)
        masks += "m" + std::to_string(k) + "," + sha + (k % 2 ? ",elsewhere" : ",object:elsewhere.obj") + ",symbol,f,0,1,base,compiler-junk,Unused,,false\n";
    decisions(original.project, {}, masks);
    const auto root = original.save("many-masks");
    const auto objects = objects_of(root, {{"yours.obj", your_object()}});
    const auto report = image_report(root, objects);
    const auto& g = row(report, "_g");
    need(g.at("state") == "matched" && g.at("strict_percent") == 100 && g.at("effective_strict_percent") == 100,
         "Unrelated masks must not make an image row incomplete", &g);
    const auto single = cli_json(scratch, root, {"--symbol", "_g", "--rebuilt-object", (objects / "yours.obj").string()});
    need(single.at("state") == "bytes-match" && single.at("extent_confirmed") == false && single.at("strict_percent") == 100 && single.at("effective_strict_percent") == 100,
         "Unrelated masks must not fail a single comparison", &single);
    for (const auto* key : {"state", "effective_state", "strict_percent", "effective_strict_percent", "extent_confirmed"})
        need(g.at(key) == row(plain, "_g").at(key), "Unrelated masks changed an image result", &g);
    for (const auto* key : {"state", "strict_percent", "effective_strict_percent", "extent_confirmed"})
        need(single.at(key) == plain_single.at(key), "Unrelated masks changed a single result", &single);
}

TEST_CASE(binding_decision_reads_grow_with_owned_rows)
{
    diffzilla::test::TempDir scratch;
    const auto run = [&](unsigned count) {
        Original original(scratch.path() / std::to_string(count));
        auto& project = original.project;
        project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1010}, 16, SectionKind::Code, 16}};
        std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}};
        for (unsigned k = 0; k < count; ++k) {
            const auto id = "owned" + std::to_string(k), name = "_" + id;
            project.symbols.push_back({id, name, {}, "code", Rva{0x1010}, SymbolBinding::External, SymbolKind::Function, 3});
            symbols.push_back({name, 0, 1, external, function_type});
        }
        std::string pairs, masks;
        const auto sha = parse_pe(original.bytes).sha256();
        for (unsigned k = 0; k < 120; ++k) {
            const auto key = "other" + std::to_string(k);
            pairs += "p" + key + "," + key + ",f,_unused\n";
            pairs += "q" + key + ",object:" + key + ".obj,g,_unused\n";
            masks += "m" + key + "," + sha + "," + key + ",symbol,f,0,1,base,compiler-junk,Unused,,false\n";
        }
        masks += "here," + sha + ",unit,symbol,f,0,1,base,compiler-junk,Unused,,false\n";
        decisions(project, pairs, masks);
        const auto root = original.save("binding");
        const auto objects = objects_of(root, {{"yours.obj", coff({{".text", body({0x33, 0xc0, 0xc3}), text_flags, {}}}, symbols)}});
        const auto start = d::object_decision_work();
        const auto report = image_report(root, objects);
        const auto work = d::object_decision_work() - start;
        need(report.at("summary").at("paired") == count, "Every owned row must exercise mask binding", &report);
        std::cout << count << " owned rows: " << work << " decision reads\n";
        need(work <= 8 * (count + 361), "Binding must read only indexed applicable decisions per row");
        return work;
    };
    const auto small = run(60), large = run(120);
    need(large <= 2 * small, "Doubling rows must grow decision reads at most linearly");
}

TEST_CASE(global_symbol_mask_work_grows_with_rows_and_masks)
{
    diffzilla::test::TempDir scratch;
    const auto run = [&](unsigned count) {
        Original original(scratch.path() / std::to_string(count));
        auto& project = original.project;
        project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1040}, count * 3, SectionKind::Code, 1}};
        std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}};
        Bytes code;
        for (unsigned k = 0; k < count; ++k) {
            const auto id = "global" + std::to_string(k);
            original.put(0x1040 + 3 * k, {0x33, 0xc0, 0xc3});
            project.symbols.push_back({id, "_" + id, {}, "code", Rva{0x1040 + 3 * k}, SymbolBinding::External, SymbolKind::Function, 3});
            symbols.push_back({"_" + id, 3 * k, 1, external, function_type});
            code.u(0x33, 1); code.u(0xc0, 1); code.u(0xc3, 1);
        }
        project.image.sha256 = parse_pe(original.bytes).sha256();
        std::string masks;
        for (unsigned k = 0; k < count; ++k)
            masks += "m" + std::to_string(k) + "," + project.image.sha256 + ",,symbol,global" + std::to_string(k) + ",0,1,both,compiler-junk,Reviewed,,false\n";
        decisions(project, {}, masks);
        const auto root = original.save("global-work");
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        Listing listing(model, &image);
        const auto object = d::parse_coff(coff({{".text", code, text_flags, {}}}, symbols));
        const auto before = d::object_decision_work();
        const d::ImageDecisionIndex index(model);
        for (unsigned k = 0; k < count; ++k) {
            const auto target = d::project_symbol_input(model, image, listing, "global" + std::to_string(k));
            const auto n = *d::find_definition(object, "_global" + std::to_string(k));
            const auto base = d::read_rebuilt_symbol(object, n);
            auto options = d::configured_options(model.diff_configuration());
            const auto bound = d::bind_project_masks(options, model, &image, object, n, target, base, {}, nullptr, nullptr, {}, &index);
            need(bound.target.masked_bytes == 1 && bound.base.masked_bytes == 1 &&
                     bound.target.applied.front().decision.id == "m" + std::to_string(k) &&
                     bound.base.applied.front().decision.id == "m" + std::to_string(k),
                 "An indexed global mask must preserve each row's original and rebuilt bytes");
            const auto result = d::compare(target, base, options);
            need(d::strict_score(result, false) == 100 && d::strict_score(result, true) == 100,
                 "Global mask indexing changed a row's score");
        }
        const auto work = d::object_decision_work() - before;
        std::cout << count << " global masks and rows: " << work << " decision reads\n";
        need(work <= 24 * count, "Global symbol mask binding grew as rows times masks");
        const auto image_start = d::object_decision_work();
        d::ImageMaskContext context;
        context.unit = "unit";
        context.anchors = std::make_shared<const d::ImageMaskContext::AnchorIndex>();
        for (unsigned k = 0; k < count; ++k) {
            const auto id = "global" + std::to_string(k);
            const auto target = d::project_symbol_input(model, image, listing, id);
            const auto n = *d::find_definition(object, "_" + id);
            const auto base = d::read_rebuilt_symbol(object, n);
            context.pairs = {{id, n}};
            auto options = d::configured_options(model.diff_configuration());
            const auto bound = d::bind_image_masks(options, model, image, object, n, target, base,
                d::MaskInputOrigin::capture(object), context, {}, nullptr, &index);
            need(bound.target.masked_bytes == 1 && bound.base.masked_bytes == 1,
                 "Per-row accepted anchors changed global mask coverage");
        }
        const auto image_work = d::object_decision_work() - image_start;
        std::cout << count << " changing image anchors: " << image_work << " decision reads\n";
        need(image_work <= 24 * count, "Per-row image anchors rebuilt every global mask index");
        const auto separate_start = d::object_decision_work();
        for (unsigned k = 0; k < count; ++k) {
            const auto id = "global" + std::to_string(k);
            const auto target = d::project_symbol_input(model, image, listing, id);
            const auto separate = d::parse_coff(coff({{".text", body({0x33, 0xc0, 0xc3}), text_flags, {}}},
                {{".text", 0, 1, static_symbol}, {"_" + id, 0, 1, external, function_type}}));
            const auto n = *d::find_definition(separate, "_" + id);
            const auto base = d::read_rebuilt_symbol(separate, n);
            auto options = d::configured_options(model.diff_configuration());
            const auto bound = d::bind_project_masks(options, model, &image, separate, n, target, base, {}, nullptr,
                                                     nullptr, {}, &index);
            need(bound.target.masked_bytes == 1 && bound.base.masked_bytes == 1,
                 "Global mask indexing changed coverage across separate objects");
        }
        const auto separate_work = d::object_decision_work() - separate_start;
        std::cout << count << " separate objects: " << separate_work << " decision reads\n";
        need(separate_work <= 24 * count, "Each object rescanned every global symbol mask");
        return std::tuple{work, image_work, separate_work};
    };
    const auto small = run(40), large = run(80);
    need(std::get<0>(large) <= 2 * std::get<0>(small) + 8 &&
             std::get<1>(large) <= 2 * std::get<1>(small) + 8 &&
             std::get<2>(large) <= 2 * std::get<2>(small) + 8,
         "Doubling global masks and rows must grow work linearly");
}

TEST_CASE(global_coordinate_mask_work_grows_with_rows_and_masks)
{
    diffzilla::test::TempDir scratch;
    const auto run = [&](bool file, bool rebuilt, unsigned count) {
        Original original(scratch.path() / (std::string(rebuilt ? "rebuilt-" : "original-") + (file ? "file-" : "rva-") + std::to_string(count)));
        auto& project = original.project;
        project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1040}, count * 3, SectionKind::Code, 1}};
        std::vector<RawSymbol> symbols{{".text", 0, 1, static_symbol}};
        Bytes code;
        for (unsigned k = 0; k < count; ++k) {
            const auto id = "global" + std::to_string(k);
            original.put(0x1040 + 3 * k, {0x33, 0xc0, 0xc3});
            project.symbols.push_back({id, "_" + id, {}, "code", Rva{0x1040 + 3 * k}, SymbolBinding::External, SymbolKind::Function, 3});
            symbols.push_back({"_" + id, 3 * k, 1, external, function_type});
            code.u(0x33, 1); code.u(0xc0, 1); code.u(0xc3, 1);
        }
        const auto coordinates = parse_pe(original.bytes);
        project.image.sha256 = coordinates.sha256();
        const auto object = d::parse_coff(coff({{".text", code, text_flags, {}}}, symbols));
        std::string masks;
        for (unsigned k = 0; k < count; ++k) {
            const auto offset = rebuilt ? object.sections()[0].raw_offset + 3 * k
                : file ? *coordinates.file_offset(Rva{0x1040 + 3 * k}, 1) : 0x1040 + 3 * k;
            masks += "m" + std::to_string(k) + "," + project.image.sha256 + ",," + (file ? "file" : "rva") + ",," +
                std::to_string(offset) + ",1," + (rebuilt ? "base" : "target") + ",compiler-junk,Reviewed,,false\n";
        }
        decisions(project, {}, masks);
        const auto root = original.save("global-work");
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        Listing listing(model, &image);
        const auto before = d::object_decision_work();
        const d::ImageDecisionIndex index(model);
        for (unsigned k = 0; k < count; ++k) {
            const auto target = d::project_symbol_input(model, image, listing, "global" + std::to_string(k));
            const auto n = *d::find_definition(object, "_global" + std::to_string(k));
            const auto base = d::read_rebuilt_symbol(object, n);
            auto options = d::configured_options(model.diff_configuration());
            const auto bound = d::bind_project_masks(options, model, &image, object, n, target, base, {}, nullptr, nullptr, {}, &index);
            need(bound.target.masked_bytes == (rebuilt ? 0 : 1) && bound.base.masked_bytes == (rebuilt ? 1 : 0) &&
                     (rebuilt ? bound.base : bound.target).applied.front().decision.id == "m" + std::to_string(k),
                 "An indexed global mask must preserve each row's original and rebuilt bytes");
            const auto result = d::compare(target, base, options);
            need(d::strict_score(result, false) == 100 && d::strict_score(result, true) == 100,
                 "Global mask indexing changed a row's score");
        }
        const auto work = d::object_decision_work() - before;
        std::cout << count << " global masks and rows: " << work << " decision reads\n";
        need(work <= 24 * count, "Global coordinate mask binding grew as rows times masks");
        return work;
    };
    for (const bool rebuilt : {false, true})
        for (const bool file : {false, true}) {
            if (rebuilt && !file) continue; // An object has file offsets, but no image RVAs.
            const auto small = run(file, rebuilt, 40), large = run(file, rebuilt, 80);
            need(large <= 2 * small + 8, "Doubling coordinate masks and rows must grow work linearly");
        }
}

TEST_CASE(competition_manifests_use_new_versions)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = original.save("versions");
    d::ImageModeOptions options;
    options.rebuilt_root = objects_of(root, {{"a.obj", one_function("_g")}, {"b.obj", one_function("_g")}});
    options.detail_bytes = 16 * 1024 * 1024;
    unsigned updates = 0;
    options.input_ready = [&](const auto& input) {
        const auto document = Json::parse(input.json);
        need(document.at("schema_version") == 2, "String competition identities require progress schema 2", &document);
        ++updates;
    };
    const auto report = Json::parse(d::image_mode_report(load_project_read_view(root / "project"), load_pe(root / "original.exe"), options).json);
    need(updates == 2 && report.at("schema_version") == d::image_mode_report_version && report.at("settings").at("pairing_policy_version") == 11,
         "The new image schema must invalidate old cached results", &report);
}

TEST_CASE(owned_numbered_rows_ignore_unowned_paired_neighbours)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1000}, 16, SectionKind::Code, 1},
                             {"data", "unit", section_at(project, 0x3000), Rva{0x3000}, 4, SectionKind::Data, 4}};
    original.symbol("f").contribution_id = "code";
    original.symbol("f").size = 6;
    original.put(0x1000, {0xb8, 0, 0, 0, 0, 0xc3});
    original.put_word(0x1001, original.base() + 0x3000);
    original.data("text", "$SG70", 0x3000, 4, SymbolBinding::Local);
    original.symbol("text").contribution_id = "data";
    original.symbol("gArr").size = 2;
    decisions(project);
    // Refresh image identity after changing the fixture's bytes.
    const auto image = parse_pe(original.bytes);
    project.image.sha256 = image.sha256();
    const auto root = original.save("numbered");
    const auto object = coff({{".text", body({0xb8, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 3, dir32}}},
                              {".data", body({0x10, 0, 0, 0}), data_flags, {}}},
                             {{".text", 0, 1, static_symbol}, {".data", 0, 2, static_symbol},
                              {"_f", 0, 1, external, function_type}, {"$SG7", 0, 2, static_symbol}, {"_gArr", 0, 2, external}});
    const auto objects = objects_of(root, {{"yours.obj", object}});
    const auto report = image_report(root, objects);
    const auto& numbered = row(report, "$SG7");
    // Literal values are checked against the pre-batch-9 executable.
    need(numbered.at("state") == "matched" && numbered.at("strict_percent") == 100 &&
             numbered.at("target_bytes") == 2 && numbered.at("base_bytes") == 2 && numbered.at("extent_confirmed") == true &&
             !numbered.at("linked").contains("shared_with"),
         "An owned numbered row must preserve its earlier score and sharing evidence", &numbered);
}


TEST_CASE(owned_externals_are_paired_only_once_in_a_mixed_project)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    with_module(original, "unit", "yours.obj", {});
    const auto root = original.save("pair-once");
    const auto objects = objects_of(root, {{"yours.obj", one_function("_g")}});
    const auto before = d::image_pairing_selections();
    const auto report = image_report(root, objects);
    need(row(report, "_g").at("strict_percent") == 100 && d::image_pairing_selections() - before == 1,
         "An owned external must skip the unowned competition pairing pass", &report);
}


TEST_CASE(binding_requested_anchors_do_not_rescan_unit_pairs_or_contributions)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    auto& project = original.project;
    project.modules = {{"unit", "Unit", "yours.obj", "modules/unit.toml"}};
    project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1000}, 0x50, SectionKind::Code, 1}};
    original.symbol("g").contribution_id = "code";
    std::string pairs;
    constexpr unsigned count = 120;
    for (unsigned n = 0; n < count; ++n) {
        const auto id = "anchor" + std::to_string(n);
        project.symbols.push_back({id, "_" + id, {}, {}, Rva{0x1040}, SymbolBinding::External, SymbolKind::Function, 3});
        project.contributions.push_back({"data" + id, "unit", section_at(project, 0x3000), Rva{0x3100 + n}, 1, SectionKind::Data, 1});
        pairs += "p" + id + ",unit," + id + ",_unused" + id + "\n";
    }
    decisions(project, pairs, "here," + parse_pe(original.bytes).sha256() + ",unit,symbol,f,0,1,base,compiler-junk,Unused,,false\n");
    const auto root = original.save("anchor-work");
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    const Listing listing(model, &image);
    const auto target = d::project_symbol_input(model, image, listing, "g");
    const auto object = d::parse_coff(coff({{".text", body({0x33, 0xc0, 0xc3, 0x33, 0xc0, 0xc3}), text_flags, {}}},
        {{".text", 0, 1, static_symbol}, {"_g", 0, 1, external, function_type}, {"_f", 3, 1, external, function_type}}));
    const auto index = *d::find_definition(object, "_g");
    const auto base = d::read_rebuilt_symbol(object, index);
    const auto start = d::object_decision_work();
    const d::ImageDecisionIndex decisions(model);
    for (unsigned n = 0; n < count; ++n) {
        auto options = d::configured_options(model.diff_configuration());
        const auto bound = d::bind_project_masks(options, model, &image, object, index, target, base, {}, nullptr, nullptr, {}, &decisions);
        need(bound.base.findings.size() == 1 && bound.base.findings.front().state == d::MaskResolutionState::OutsideScope,
             "The requested anchor must be resolved in its actual owned range");
    }
    const auto work = d::object_decision_work() - start;
    std::cout << count << " anchor bindings: " << work << " decision and contribution reads\n";
    need(work <= 8 * (count + 242), "Requested anchors must not scan unrelated unit pairs or contributions per row");
}

TEST_CASE(linked_mask_capture_accepts_more_than_the_old_decision_count)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto image = parse_pe(original.bytes);
    std::vector<DiffMask> masks(65537);
    for (std::size_t n = 0; n < masks.size(); ++n) {
        auto& mask = masks[n];
        mask.id = "m" + std::to_string(n);
        mask.image_sha256 = image.sha256();
        mask.unit = "elsewhere";
        mask.symbol = "f";
        mask.size = 1;
        mask.note = "Reviewed";
    }
    const auto captured = d::capture_linked_symbol_masks(image, image, masks, {}, std::string(64, 'a'), {}, 64 * 1024 * 1024);
    need(captured.decisions().size() == 65537, "A retained linked mask capture must not refuse the project mask count");
    d::ProjectMaskBinding binding;
    binding.decisions = masks;
    d::Result physical;
    physical.complete = true;
    need(d::assess_project_masks(binding, physical).size() == 65537, "Every retained decision must receive an assessment");
}


TEST_CASE(image_store_and_partial_agree_with_existing_fixtures)
{
    diffzilla::test::TempDir scratch;
    for (unsigned scenario = 0; scenario != 5; ++scenario) {
        Original original(scratch.path() / ("case" + std::to_string(scenario)));
        if (scenario == 4)
            decisions(original.project, {}, "mask," + parse_pe(original.bytes).sha256() + ",,symbol,g,0,1,target,compiler-junk,Reviewed,,false\n");
        const auto root = original.save("stored");
        const auto objects = objects_of(root, scenario == 0
            ? std::initializer_list<std::pair<const char*, std::vector<std::byte>>>{{"names.obj", your_object()}}
            : scenario == 1 || scenario == 4
            ? std::initializer_list<std::pair<const char*, std::vector<std::byte>>>{{"g.obj", only_g(false)}}
            : std::initializer_list<std::pair<const char*, std::vector<std::byte>>>{{"a.obj", only_g(scenario == 3)}, {"b.obj", only_g(scenario == 3)}});
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        d::ImageModeOptions options; options.rebuilt_root = objects;
        const auto plain = d::image_mode_report(model, image, options);
        d::ImageResultStore store(root / "project", d::image_store_context(model, image, options, "agreement"));
        auto stored_options = options; stored_options.dependency_proofs = true; stored_options.detail_bytes = 16 * 1024 * 1024;
        stored_options.input_ready = [&](const auto& update) { store.put(update); };
        const auto stored = d::image_mode_report(model, image, stored_options); store.finish(stored);
        need(stored.json == plain.json && stored.text == plain.text, "Store comparison changed an existing image fixture");
        {
            ReadCounter reads;
            const auto loaded = store.load(); need(loaded.has_value(), "An image fixture did not load");
            need(loaded->report.json == plain.json && loaded->report.text == plain.text && ReadCounter::reads.empty(),
                 "Stored fixture report differs or reads outputs");
            options.retained = stored.inputs; options.changed_only = true;
            const auto partial = d::image_mode_report(model, image, options);
            need(partial.json == plain.json && partial.text == plain.text && ReadCounter::reads.empty(),
                 "Partial fixture report differs or reads unchanged outputs");
        }
        if (scenario == 2 || scenario == 3) {
            // A changed definition changes a competition or the chosen COMDAT carrier.
            testing::PdbDiffFixture::write(objects / "a.obj", scenario == 3 ? only_g(true, {0x33, 0xc0, 0x40, 0xc3}) : one_function("_different"));
            fs::last_write_time(objects / "a.obj", fs::last_write_time(objects / "a.obj") + std::chrono::seconds(1));
            d::ImageModeReport partial;
            { ReadCounter reads; partial = d::image_mode_report(model, image, options);
              need(ReadCounter::reads.size() == 1 && ReadCounter::reads.at("a.obj") == 1, "Changed carrier reread another object"); }
            auto fresh = options; fresh.changed_only = false; fresh.retained = {};
            const auto full = d::image_mode_report(model, image, fresh);
            need(partial.json == full.json && partial.text == full.text, "Changed cross-object fact differs from a full collect");
            fs::remove(objects / "a.obj");
            options.retained = partial.inputs;
            const auto removed = d::image_mode_report(model, image, options);
            need(removed.json == d::image_mode_report(model, image, fresh).json, "Removed competition/carrier differs from full collect");
        }
    }
}

TEST_CASE(no_module_dependency_covers_named_starts_and_binder)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = original.save("proof");
    const auto objects = objects_of(root, {{"g.obj", only_g(false)}});
    detail::RevisionEditor editor(load_project_snapshot(root / "project"));
    const auto before = editor.draft();
    d::ImageModeOptions options; options.rebuilt_root = objects;
    options.detail_bytes = 4 * 1024 * 1024; options.dependency_proofs = true;
    d::ImageInputUpdate update;
    options.input_ready = [&](const auto& value) { update = value; };
    (void)d::image_mode_report(before, load_pe(root / "original.exe"), options);
    need(update.dependencies.known(), "No-module rows have no dependency proof");
    SymbolPatch patch; patch.name = "_near"; patch.rva = Rva{0x1012};
    patch.binding = SymbolBinding::External; patch.kind = SymbolKind::Function;
    editor.apply(std::vector<Operation>{SymbolOperation{"near", EditMode::Add, patch}}, "Add named boundary");
    need(!update.dependencies.advance(d::image_revision_changes(before, editor.draft())), "A named boundary did not invalidate the no-module proof");
}


TEST_CASE(image_cache_cli_preserves_report_and_inventory)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    const auto root = ready(original, "cache-cli");
    const auto objects = objects_of(root, {{"a.obj", only_g(true)}, {"b.obj", only_g(true)}});
    const auto run = [&](bool cached) {
        std::vector<std::string> args{"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
            "--mode", "image", "--rebuilt-root", objects.string(), "--format", "json"};
        if (cached) { args.push_back("--cache"); args.push_back((root / "project").string()); }
        return diffzilla::spec::run_cli(scratch, args);
    };
    for (unsigned edit = 0; edit != 4; ++edit) {
        if (edit == 1) testing::PdbDiffFixture::write(objects / "new.obj", only_g(false));
        if (edit == 2) fs::rename(objects / "new.obj", objects / "renamed.obj");
        if (edit == 3) fs::remove(objects / "renamed.obj");
        const auto plain = run(false), written = run(true), opened = run(true);
        need((plain.status == 0 || plain.status == 3) && plain.status == written.status && plain.status == opened.status,
             "Image cache CLI changed the comparison's exit status");
        need(written.output.find("cache missed") != std::string::npos && opened.output.find("reused from the cache") != std::string::npos,
             "CLI did not actually miss then reuse image results");
        const auto report_only = [](std::string text) {
            const auto first = text.find('{'); return first == std::string::npos ? text : text.substr(first);
        };
        need(plain.output == report_only(written.output) && plain.output == report_only(opened.output), "Image cache CLI changed the report or inventory");
    }
    need(fs::is_regular_file(root / "project/.local/diffzilla/diff/cache/image/summary.json"), "CLI did not save machine-local image results");
}

// A new process has no library listing yet. The cache check lists the library paths itself, so a second
// --cache run with library_paths reuses the saved results instead of comparing every object again.
TEST_CASE(image_cache_cli_reuses_results_with_library_paths)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.project.diff_configuration = parse_diff_configuration(
        {{"diff.toml", "schema_version = 1\nlibrary_paths = ['../vendor']\n"}});
    const auto root = ready(original, "cache-libraries");
    fs::create_directories(root / "vendor");
    std::ofstream(root / "vendor" / "one.lib", std::ios::binary) << "!<arch>\n";
    const auto objects = objects_of(root, {{"a.obj", only_g(true)}});
    const auto run = [&]() {
        return diffzilla::spec::run_cli(scratch, {"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
            "--mode", "image", "--rebuilt-root", objects.string(), "--format", "json", "--cache", (root / "project").string()});
    };
    const auto written = run(), opened = run();
    need(written.output.find("cache missed") != std::string::npos, "The first --cache run must compare the objects");
    need(opened.output.find("reused from the cache") != std::string::npos,
         "A second --cache run with library_paths and nothing changed compared the objects again");
    std::ofstream(root / "vendor" / "two.lib", std::ios::binary) << "!<arch>\n";
    need(run().output.find("cache missed") != std::string::npos, "A new library in library_paths must miss the cache");
}

namespace {
// A library folder with one readable library and one that cannot be read, an OMF library cut off in its
// header. The objects folder has one object.
struct SkippedLibraryFolder {
    diffzilla::test::TempDir scratch;
    fs::path root, objects;
    explicit SkippedLibraryFolder(std::string_view library_paths)
    {
        Original original(scratch.path());
        original.project.diff_configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version = 1\nlibrary_paths = " + std::string(library_paths) + "\n"}});
        root = ready(original, "skipped-library");
        fs::create_directories(root / "vendor");
        std::vector<std::byte> good;
        for (const char c : std::string_view("!<arch>\n")) good.push_back(std::byte(c));
        testing::archive_append(good, "h.obj/", one_function("_h"));
        testing::PdbDiffFixture::write(root / "vendor" / "good.lib", good);
        write_omf();
        objects = objects_of(root, {{"a.obj", only_g(true)}});
    }
    void write_omf(std::uint8_t size = 0x0d) const
    {
        const std::vector<std::byte> omf{std::byte{0xf0}, std::byte{size}, std::byte{0}, std::byte{0},
                                         std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}};
        testing::PdbDiffFixture::write(root / "vendor" / "bad.lib", omf);
    }
    d::ImageModeReport report() const
    {
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        return d::image_mode_report(load_project_read_view(root / "project"), load_pe(root / "original.exe"), options);
    }
    diffzilla::spec::Run cli(bool cache = false) const
    {
        std::vector<std::string> args{"diff", (root / "project").string(), "--image", (root / "original.exe").string(),
            "--mode", "image", "--rebuilt-root", objects.string(), "--format", "json"};
        if (cache) { args.push_back("--cache"); args.push_back((root / "project").string()); }
        return diffzilla::spec::run_cli(scratch, args);
    }
};
void need_output(bool value, const char* message, const std::string& output)
{
    if (!value) std::cerr << output.substr(0, 6000) << '\n';
    diffzilla::test::need(value, message);
}
bool ends_with(const Json& value, std::string_view suffix)
{
    return value.is_string() && value.get_ref<const std::string&>().ends_with(suffix);
}
bool mentions(const Json& rows, std::string_view field, std::string_view text)
{
    return std::ranges::any_of(rows, [&](const Json& row) {
        return row.contains(field) && row.at(field).get_ref<const std::string&>().find(text) != std::string::npos;
    });
}
} // namespace

// A standard compiler folder in library_paths can have libraries in other formats. Each such file is a note, and
// the comparison still reads the other libraries, has the same exit status and can be reused.
TEST_CASE(unreadable_file_in_a_library_folder_is_a_note)
{
    SkippedLibraryFolder f("['../vendor']");
    const auto report = f.report();
    const auto document = Json::parse(report.json);
    need(report.unreadable == 0 && document.at("rejected_inputs").empty(),
         "A file found in a library folder must not be a rejected input", &document.at("rejected_inputs"));
    need(!document.contains("settings_problems") || !mentions(document.at("settings_problems"), "message", "bad.lib"),
         "A file found in a library folder must not be a settings problem", &document);
    const auto& skipped = document.at("skipped_library_files");
    need(skipped.size() == 1 && ends_with(skipped[0].at("path"), "vendor/bad.lib") &&
         skipped[0].at("library_path") == "../vendor" && mentions(skipped, "error", "truncated library header") &&
         document.at("summary").at("skipped_library_files") == 1,
         "The skipped file, its folder and the reason must be in the report", &skipped);
    need(report.text.find("Skipped library file ") != std::string::npos &&
         report.text.find("bad.lib in library folder ../vendor. It could not be read: ") != std::string::npos,
         "The text report must say which file was skipped and why");
    need(std::ranges::any_of(document.at("inputs"), [](const Json& input) { return ends_with(input.at("path"), "vendor/good.lib"); }),
         "The readable library in the same folder must still be read", &document.at("inputs"));
    d::ImageModeOptions options;
    options.rebuilt_root = f.objects;
    options.capture_create_module = true;
    const auto model = load_project_read_view(f.root / "project");
    const auto kept = d::image_mode_report(model, load_pe(f.root / "original.exe"), options);
    need(kept.inputs.folder_comparison_current(model, options, nullptr),
         "A skipped library file must not stop the desktop app from reusing the comparison");
    // Refreshes that reuse the last comparison still have the note.
    options.capture_create_module = false;
    options.retained = kept.inputs;
    options.changed_only = true;
    const auto changed = Json::parse(d::image_mode_report(model, load_pe(f.root / "original.exe"), options).json);
    options.retained = {};
    options.changed_only = false;
    options.reuse_inputs = true;
    options.previous_inputs = kept.inputs;
    const auto reused = Json::parse(d::image_mode_report(model, load_pe(f.root / "original.exe"), options).json);
    for (const auto* again : {&changed, &reused})
        need(again->contains("skipped_library_files") && again->at("skipped_library_files") == skipped &&
             again->at("rejected_inputs").empty(), "A refresh lost the skipped library file note", again);
    const auto with_note = f.cli();
    fs::remove(f.root / "vendor" / "bad.lib");
    const auto without = f.cli();
    need_output(with_note.status != 1 && with_note.status == without.status,
                "A skipped library file must not change the exit status", with_note.output);
}

// Some modules of an OMF library can be 16-bit or otherwise unsupported. In a listed folder they are one note
// for the library, which changes neither the exit status nor the reuse of the comparison.
TEST_CASE(unreadable_modules_of_a_library_in_a_folder_are_one_note)
{
    const auto write_library = [](const SkippedLibraryFolder& f) {
        const auto narrow = [](std::string_view name) {
            testing::OmfModule module(name);
            module.record(0x96, testing::OmfModule::text("") + testing::OmfModule::text("_TEXT") + testing::OmfModule::text("CODE"));
            module.record(0x98, "\x28" + testing::OmfModule::number(1, 2) + "\x02\x03\x01");
            return module.record(0xa0, "\x01" + testing::OmfModule::number(0, 2) + "\xc3").end();
        };
        testing::OmfLibrary library;
        library.add(narrow("first")).add(testing::OmfModule("good").code("\xc3", {"_omf"}).end()).add(narrow("second")).finish();
        testing::PdbDiffFixture::write(f.root / "vendor" / "bad.lib", library.bytes);
    };
    SkippedLibraryFolder f("['../vendor']");
    write_library(f);
    d::ImageModeOptions options;
    options.rebuilt_root = f.objects;
    options.capture_create_module = true;
    const auto model = load_project_read_view(f.root / "project");
    const auto image = load_pe(f.root / "original.exe");
    const auto first = d::image_mode_report(model, image, options);
    const auto document = Json::parse(first.json);
    need(first.unreadable == 0 && document.at("rejected_inputs").empty() && !document.contains("settings_problems"),
         "Unreadable modules in a library folder must not be problems", &document);
    const auto& skipped = document.at("skipped_library_files");
    need(skipped.size() == 1 && ends_with(skipped[0].at("path"), "vendor/bad.lib") && skipped[0].at("unread_modules") == 2 &&
         skipped[0].at("error").get_ref<const std::string&>().starts_with("2 of 3 modules could not be read; first: module first: "),
         "The library must have one note with the number and the first reason", &skipped);
    need(first.text.find("Partly read library file ") != std::string::npos, "The text report must have the note");
    need_output(first.text.find("1 object in a library the original does not use") != std::string::npos,
                "The readable module must still be read", first.text);
    need(first.inputs.folder_comparison_current(model, options, nullptr), "Unreadable modules stopped the reuse of the comparison");
    options.capture_create_module = false;
    options.retained = first.inputs;
    options.changed_only = true;
    const auto changed = Json::parse(d::image_mode_report(model, image, options).json);
    need(changed.at("skipped_library_files") == skipped && changed.at("rejected_inputs").empty(), "A refresh lost the note", &changed);
    const auto with_note = f.cli();
    fs::remove(f.root / "vendor" / "bad.lib");
    need_output(with_note.status != 1 && with_note.status == f.cli().status, "The note must not change the exit status", with_note.output);

    SkippedLibraryFolder listed("['../vendor/bad.lib']");
    write_library(listed);
    need(listed.report().unreadable == 2 && listed.cli().status == 1, "A library listed by its own path must report each unreadable module");
}

// A library listed by its own path is a choice, so a file that cannot be read is still a problem, even when a
// listed folder also has it.
TEST_CASE(unreadable_library_listed_by_its_own_path_is_a_problem)
{
    for (const auto* paths : {"['../vendor/bad.lib']", "['../vendor', '../vendor/bad.lib']", "['../vendor/bad.lib', '../vendor']"}) {
        SkippedLibraryFolder f(paths);
        const auto report = f.report();
        const auto document = Json::parse(report.json);
        need(report.unreadable == 1 && mentions(document.at("rejected_inputs"), "path", "bad.lib") &&
             mentions(document.at("settings_problems"), "message", "could not be read") &&
             !document.contains("skipped_library_files"),
             "A library listed by its own path that cannot be read must stay a problem", &document);
        need(f.cli().status == 1, "A library listed by its own path that cannot be read must exit with status 1");
    }
}

TEST_CASE(image_cache_cli_reuses_results_with_a_skipped_library_file)
{
    SkippedLibraryFolder f("['../vendor']");
    const auto written = f.cli(true), opened = f.cli(true);
    need_output(written.output.find("cache missed") != std::string::npos, "The first --cache run must compare the objects", written.output);
    need_output(opened.output.find("reused from the cache") != std::string::npos,
                "A skipped library file must not stop --cache from reusing the results", opened.output);
    need_output(written.status != 1 && written.status == opened.status && opened.output.find("skipped_library_files") != std::string::npos,
                "The reused report must have the note and the same exit status", opened.output);
    f.write_omf(0x0e);
    need(f.cli(true).output.find("cache missed") != std::string::npos, "A changed skipped file must miss the cache");
}

// No module owns `_cnt`, so it can be the static of either object. A distance from it then proves nothing.
TEST_CASE(a_distance_from_a_static_that_two_objects_have_does_not_match_by_the_address)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3});
    original.put_word(0x1001, original.base() + 0x3085);
    // A base relocation shows that the operand is an address.
    original.put(0x2100, {0, 0x10, 0, 0, 12, 0, 0, 0, 1, 0x30, 0, 0});
    testing::put32(original.bytes, testing::SyntheticPe::directories + 5 * 8, 0x2100);
    testing::put32(original.bytes, testing::SyntheticPe::directories + 5 * 8 + 4, 12);
    original.data("handler", "_handler", 0x3080);
    original.data("cnt", "_cnt", 0x3088);
    original.symbol("f").size = 6;
    original.project.toolchain = "watcom10.6";
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    derive_format_state(original.project);
    const auto root = original.save("statics");
    const auto reads = coff({{".text", body({0xa1, 0xfd, 0xff, 0xff, 0xff, 0xc3}), text_flags, {{1, 1, dir32}}},
                             {".data", body({0, 0, 0, 0}), data_flags, {}}},
                            {{"_f", 0, 1, external, function_type}, {"_cnt", 0, 2, static_symbol}});
    const auto has = [&](std::uint8_t storage) { return coff({{".data", body({0, 0, 0, 0}), data_flags, {}}}, {{"_cnt", 0, 1, storage}}); };
    const auto alone = image_report(root, folder(root, "alone", {{"a.obj", reads}}));
    need(row(alone, "_f").at("strict_percent") == 100, "The only static of that name should match", &row(alone, "_f"));
    need(alone.dump().find("No module owns _cnt") == std::string::npos, "A report of all objects says that some were not checked", &row(alone, "_f"));
    const auto twice = image_report(root, folder(root, "twice", {{"a.obj", reads}, {"b.obj", has(static_symbol)}}));
    need(row(twice, "_f").at("strict_percent").get<double>() < 100, "A static that two objects have matched by its address", &row(twice, "_f"));
    // An object that can't be read can have the static too.
    const auto cut = folder(root, "cut", {{"a.obj", reads}, {"b.obj", has(static_symbol)}});
    std::filesystem::resize_file(cut / "b.obj", 30);
    const auto partial = image_report(root, cut);
    need(partial.dump().find("No module owns _cnt") != std::string::npos, "Nothing says that an object was not checked for the static", &row(partial, "_f"));

    // A saved result of the first object is not used once another object has the static too.
    const auto objects = folder(root, "changing", {{"a.obj", reads}});
    const auto model = load_project_read_view(root / "project");
    const auto image = load_pe(root / "original.exe");
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.dependency_proofs = true;
    options.object_result_bytes = 16 * 1024 * 1024;
    const auto first = d::image_mode_report(model, image, options);
    need(first.objects_computed == 1, "The fixture should compare one object");
    options.previous_object_results = first.object_results;
    need(d::image_mode_report(model, image, options).objects_reused == 1, "The fixture should reuse an unchanged object");
    testing::PdbDiffFixture::write(objects / "b.obj", has(static_symbol));
    const auto later = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(later, "_f").at("strict_percent").get<double>() < 100, "A result from before the second static was used again", &row(later, "_f"));
}

// The original reads _cnt, which the mapping says is a static of a module, but your object refers to it as an external.
// The link can't bind that.
TEST_CASE(an_external_reference_never_matches_a_static_of_a_module)
{
    for (const char* toolchain : {"", "msvc6.0", "watcom10.6"}) for (const bool function_owned : {false, true}) {
        diffzilla::test::TempDir scratch;
        Original original(scratch.path());
        original.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3});
        original.put_word(0x1001, original.base() + 0x3084);
        original.put_word(0x3090, original.base() + 0x3084);
        original.data("cnt", "_cnt", 0x3084, 4, SymbolBinding::Local);
        original.data("pointer", "_pointer", 0x3090, 4);
        original.symbol("f").size = 6;
        auto& project = original.project;
        project.toolchain = toolchain;
        project.image.sha256 = parse_pe(original.bytes).sha256();
        project.modules = {{"other", "Other", "other.obj", "modules/other.toml"}};
        project.contributions = {{"data", "other", section_at(project, 0x3000), Rva{0x3084}, 4, SectionKind::Data, 4}};
        original.symbol("cnt").contribution_id = "data";
        if (function_owned) {
            project.modules.push_back({"unit", "Unit", "a.obj", "modules/unit.toml"});
            project.contributions.push_back({"code", "unit", section_at(project, 0x1000), Rva{0x1000}, 6, SectionKind::Code, 1});
            original.symbol("f").contribution_id = "code";
            project.references.push_back({"field", "code", Rva{0x1001}, RelocationKind::Dir32, "cnt", 0, Rva{0x3084}, ReferenceState::Accepted});
        }
        derive_format_state(project);
        const auto root = original.save("statics");
        const auto reads = [&](std::uint8_t storage, std::int16_t section) {
            return coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", body({0, 0, 0, 0}), data_flags, {}}},
                        {{"_f", 0, 1, external, function_type}, {"_cnt", 0, section, storage}});
        };
        const auto points = coff({{".data", body({0, 0, 0, 0}), data_flags, {{0, 1, dir32}}}}, {{"_pointer", 0, 1, external}, {"_cnt", 0, 0, external}});
        const auto defines = coff({{".data", body({0, 0, 0, 0}), data_flags, {}}}, {{"_cnt", 0, 1, external}});
        const auto reason = "Your object refers to _cnt in another object, but the mapping says it is a static, which no other object can use";
        // Another object of yours that defines the external changes nothing.
        for (const bool defined : {false, true}) {
            const auto objects = defined ? folder(root, "defined", {{"a.obj", reads(external, 0)}, {"p.obj", points}, {"c.obj", defines}})
                                         : folder(root, "undefined", {{"a.obj", reads(external, 0)}, {"p.obj", points}});
            const auto report = image_report(root, objects);
            const auto& f = row(report, "_f");
            need(f.at("state") == "differing" && f.at("strict_percent").get<double>() < 100, "An external matches a static of another module", &f);
            need(row(report, "_pointer").at("strict_percent").get<double>() < 100, "A pointer to an external matches a static", &row(report, "_pointer"));
            need(row(report, "_pointer").dump().find(reason) != std::string::npos, "The data row doesn't say why", &row(report, "_pointer"));
        }
        testing::PdbDiffFixture::write(root / "a.obj", reads(external, 0));
        const auto single = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "a.obj").string()});
        need(single.at("strict_percent").get<double>() < 100, "The single comparison matches it", &single);
        need(single.dump().find(reason) != std::string::npos, "The row doesn't say why", &single);
        // Your object defines the external itself, so its reference is no undefined one.
        need(row(image_report(root, folder(root, "own", {{"a.obj", reads(external, 2)}})), "_f").at("strict_percent") == 100,
             "An external that the object defines differs");
        // The mapping had the wrong binding.
        original.symbol("cnt").binding = SymbolBinding::External;
        derive_format_state(project);
        const auto corrected = original.save("corrected");
        const auto right = image_report(corrected, folder(corrected, "objects", {{"a.obj", reads(external, 0)}, {"p.obj", points}}));
        need(row(right, "_f").at("strict_percent") == 100 && row(right, "_pointer").at("strict_percent") == 100, "An external of another module differs",
             &row(right, "_f"));
    }
}
// A second symbol with the name doesn't hide it: the reference of the original says which one it is.
TEST_CASE(an_external_reference_matches_the_external_of_two_symbols_with_its_name)
{
    diffzilla::test::TempDir scratch;
    Original original(scratch.path());
    original.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3});
    original.put(0x1010, {0xa1, 0, 0, 0, 0, 0xc3});
    original.put_word(0x1001, original.base() + 0x3084);
    original.put_word(0x1011, original.base() + 0x3088);
    original.data("static", "_cnt", 0x3084, 4, SymbolBinding::Local);
    original.data("global", "_cnt", 0x3088, 4);
    original.symbol("f").size = original.symbol("g").size = 6;
    auto& project = original.project;
    project.image.sha256 = parse_pe(original.bytes).sha256();
    project.modules = {{"other", "Other", "other.obj", "modules/other.toml"}};
    project.contributions = {{"data", "other", section_at(project, 0x3000), Rva{0x3084}, 4, SectionKind::Data, 4}};
    original.symbol("static").contribution_id = "data";
    derive_format_state(project);
    const auto root = original.save("both");
    const auto code = body({0xa1, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xa1, 0, 0, 0, 0, 0xc3});
    const auto report = image_report(root, folder(root, "objects", {{"a.obj", coff({{".text", code, text_flags, {{1, 2, dir32}, {17, 2, dir32}}}},
        {{"_f", 0, 1, external, function_type}, {"_g", 16, 1, external, function_type}, {"_cnt", 0, 0, external}})}}));
    need(row(report, "_f").at("strict_percent").get<double>() < 100, "The external matches the static", &row(report, "_f"));
    need(row(report, "_g").at("strict_percent") == 100, "The external doesn't match the external", &row(report, "_g"));
}
// No module owns _cnt, and two of your objects have a static of that name. At most one of them is it.
TEST_CASE(a_static_that_two_objects_have_is_not_a_certain_match)
{
    for (const char* toolchain : {"", "msvc6.0", "watcom10.6"}) for (const bool function_owned : {false, true}) {
        diffzilla::test::TempDir scratch;
        Original original(scratch.path());
        for (const auto at : {0x1000u, 0x1010u}) {
            original.put(at, {0xa1, 0, 0, 0, 0, 0xc3});
            original.put_word(at + 1, original.base() + 0x3084);
        }
        original.put_word(0x3090, original.base() + 0x3084);
        original.data("cnt", "_cnt", 0x3084, 4);
        original.data("pointer", "_pointer", 0x3090, 4);
        original.symbol("f").size = original.symbol("g").size = 6;
        auto& project = original.project;
        project.toolchain = toolchain;
        project.image.sha256 = parse_pe(original.bytes).sha256();
        if (function_owned) {
            project.modules = {{"unit", "Unit", "a.obj", "modules/unit.toml"}};
            project.contributions = {{"code", "unit", section_at(project, 0x1000), Rva{0x1000}, 6, SectionKind::Code, 1}};
            original.symbol("f").contribution_id = "code";
            project.references.push_back({"field", "code", Rva{0x1001}, RelocationKind::Dir32, "cnt", 0, Rva{0x3084}, ReferenceState::Accepted});
        }
        derive_format_state(project);
        const auto root = original.save("statics");
        const auto reads = [&](const char* name) {
            return coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", body({0, 0, 0, 0}), data_flags, {}}},
                        {{name, 0, 1, external, function_type}, {"_cnt", 0, 2, static_symbol}});
        };
        const auto points = coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 1, dir32}}}}, {{"_pointer", 0, 1, external}, {"_cnt", 4, 1, static_symbol}});
        const auto alone = image_report(root, folder(root, "alone", {{"a.obj", reads("_f")}}));
        need(row(alone, "_f").at("strict_percent") == 100 && row(alone, "_f").at("state") == "matched", "The only static differs", &row(alone, "_f"));
        need(alone.dump().find("No module owns _cnt") == std::string::npos, "A report of all objects says that some were not checked");
        const auto both = image_report(root, folder(root, "both", {{"a.obj", reads("_f")}, {"b.obj", reads("_g")}, {"p.obj", points}}));
        for (const auto* name : {"_f", "_g", "_pointer"}) {
            need(row(both, name).at("state") == "incomplete" && row(both, name).at("analysis_complete") == false, "Both statics match one symbol", &row(both, name));
            need(row(both, name).at("diagnostics").dump().find("At most one of them is this symbol") != std::string::npos,
                 "The row doesn't say why", &row(both, name));
        }
        // An external of that name is no static, and the linker keeps one copy of an external COMDAT, with the statics in it.
        const auto beside = image_report(root, folder(root, "beside", {{"a.obj", reads("_f")}, {"b.obj", one_int("_cnt", external)},
            {"c.obj", coff({{".data", body({0, 0, 0, 0}), data_flags | 0x1000u, {}}}, {{"_table", 0, 1, external}, {"_cnt", 0, 1, static_symbol}})}}));
        need(row(beside, "_f").at("strict_percent") == 100 && row(beside, "_f").at("state") == "matched", "An external or a shared copy counts as a second static",
             &row(beside, "_f"));
        // One symbol, or part of the objects.
        testing::PdbDiffFixture::write(root / "a.obj", reads("_f"));
        const auto single = cli_json(scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "a.obj").string()});
        need(single.at("strict_percent") == 100 && single.dump().find("No module owns _cnt in the mapping, and this comparison didn't look") != std::string::npos,
             "The single comparison doesn't say that the other objects were not checked", &single);

        const auto objects = folder(root, "changing", {{"a.obj", reads("_f")}});
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.dependency_proofs = true;
        options.object_result_bytes = 16 * 1024 * 1024;
        const auto run = [&] {
            const auto result = d::image_mode_report(model, image, options);
            options.previous_object_results = result.object_results;
            return std::pair{Json::parse(result.json), result.objects_reused};
        };
        run();
        need(run().second == 1, "The fixture should reuse an unchanged object");
        testing::PdbDiffFixture::write(objects / "b.obj", reads("_g"));
        const auto gained = run().first;
        need(row(gained, "_f").at("state") == "incomplete", "A result from before the second static was used again", &row(gained, "_f"));
        fs::remove(objects / "b.obj");
        const auto lost = run().first;
        need(row(lost, "_f").at("strict_percent") == 100 && row(lost, "_f").at("state") == "matched", "A result from before the second static went away was used again", &row(lost, "_f"));
        // With a module, the symbol is the static of that module's object only.
        if (!function_owned) continue;
        project.contributions.push_back({"data", "unit", section_at(project, 0x3000), Rva{0x3084}, 4, SectionKind::Data, 4});
        original.symbol("cnt").contribution_id = "data";
        original.symbol("cnt").binding = SymbolBinding::Local;
        derive_format_state(project);
        const auto owned = original.save("owned");
        const auto settled = image_report(owned, folder(owned, "objects", {{"a.obj", reads("_f")}, {"b.obj", reads("_g")}}));
        need(row(settled, "_f").at("strict_percent") == 100 && row(settled, "_f").at("state") == "matched", "A module doesn't settle it", &row(settled, "_f"));
    }
}

// _f and _g each read a _cnt, and every object can have its own static of that name.
struct OwnStatics {
    diffzilla::test::TempDir scratch;
    Original original{scratch.path()};
    explicit OwnStatics(std::uint32_t f_reads = 0x3084, std::uint32_t g_reads = 0x3084)
    {
        for (const auto& [at, reads] : {std::pair{0x1000u, f_reads}, std::pair{0x1010u, g_reads}}) {
            original.put(at, {0xa1, 0, 0, 0, 0, 0xc3});
            original.put_word(at + 1, original.base() + reads);
        }
        original.symbol("f").size = original.symbol("g").size = 6;
        original.data("cnt", "_cnt", 0x3084, 4);
        original.project.toolchain = "msvc6.0";
        original.project.image.sha256 = parse_pe(original.bytes).sha256();
    }
    void own(const char* symbol, const char* module, const char* object, SectionKind kind = SectionKind::Data)
    {
        auto& project = original.project;
        if (std::ranges::none_of(project.modules, [&](const auto& m) { return m.id == module; }))
            project.modules.push_back({module, "The " + std::string(module) + " module", object, "modules/" + std::string(module) + ".toml"});
        auto& row = original.symbol(symbol);
        const auto section = section_at(project, row.rva->value & ~0xfffu);
        project.contributions.push_back({std::string(symbol) + "-bytes", module, section, *row.rva,
                                         static_cast<std::uint32_t>(*row.size), kind, kind == SectionKind::Code ? 1u : 4u});
        row.contribution_id = std::string(symbol) + "-bytes";
    }
    fs::path save(std::string_view name) { derive_format_state(original.project); return original.save(name); }
    // `value` is in the static, and `last` is the last instruction: c3 is what the original has.
    static std::vector<std::byte> reads(const char* name, unsigned value = 0, unsigned last = 0xc3)
    {
        return coff({{".text", body({0xa1, 0, 0, 0, 0, last}), text_flags, {{1, 1, dir32}}}, {".data", body({value, 0, 0, 0}), data_flags, {}}},
                    {{name, 0, 1, external, function_type}, {"_cnt", 0, 2, static_symbol}});
    }
};
// The compiler's number for a pointer says nothing, so a link from _f finds it. It leads to a static as any other field does.
TEST_CASE(numbered_data_looks_for_the_static_in_the_other_objects)
{
    OwnStatics fixture(0x3080);
    fixture.original.data("pointer", "$T9", 0x3080, 4, SymbolBinding::Local);
    fixture.original.put_word(0x3080, fixture.original.base() + 0x3084);
    fixture.original.project.image.sha256 = parse_pe(fixture.original.bytes).sha256();
    const auto root = fixture.save("numbered");
    const auto pointer = coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}},
                               {".data", body({0, 0, 0, 0}), data_flags, {{0, 2, dir32}}}, {".data", body({0, 0, 0, 0}), data_flags, {}}},
                              {{"_f", 0, 1, external, function_type}, {"$T5", 0, 2, static_symbol}, {"_cnt", 0, 3, static_symbol}});
    const auto has = [](const Json& found, const char* text) {
        const auto in = [&](const char* field) { return found.contains(field) && found.at(field).dump().find(text) != std::string::npos; };
        return in("annotations") || in("diagnostics");
    };
    const auto alone = image_report(root, folder(root, "alone", {{"a.obj", pointer}}));
    need(row(alone, "$T5").at("strict_percent") == 100 && !row(alone, "$T5").contains("unproved_static"),
         "The only static of that name is not certain", &row(alone, "$T5"));
    need(!has(row(alone, "$T5"), "didn't look for a static"), "A report of every object says that it didn't look", &row(alone, "$T5"));
    const auto both = image_report(root, folder(root, "both", {{"a.obj", pointer}, {"b.obj", OwnStatics::reads("_g")}}));
    need(row(both, "$T5").value("unproved_static", false) && row(both, "$T5").at("state") == "incomplete",
         "Numbered data matches a static that two objects have", &row(both, "$T5"));

    // With a module of another object the static is certainly another one, also when your object has a module.
    fixture.own("cnt", "unit", "x.obj");
    fixture.original.symbol("cnt").binding = SymbolBinding::Local;
    for (const bool owned : {false, true}) {
        if (owned) {
            fixture.own("f", "second", "a.obj", SectionKind::Code);
            fixture.own("pointer", "second", "a.obj");
        }
        const auto settled = fixture.save(owned ? "both-owned" : "owned");
        const auto report = image_report(settled, folder(settled, "objects", {{"a.obj", pointer}, {"x.obj", OwnStatics::reads("_x", 5)}}));
        need(row(report, "$T5").at("state") == "differing" && row(report, "$T5").at("strict_percent").get<double>() < 100,
             "Numbered data matches the static of another module", &row(report, "$T5"));
        need(has(row(report, "$T5"), "belongs to the module of another object"), "The numbered row doesn't say why", &row(report, "$T5"));
    }
}
// The linker keeps one copy of an inline function. The copies of the other objects are as good, and say so.
TEST_CASE(a_copy_of_an_inline_function_can_use_the_static_of_another_object)
{
    const auto copy = [](std::uint16_t selection, unsigned value) {
        const testing::codeview::RawSymbol auxiliary{"\x06", 0, 0, 0, selection};
        auto bytes = coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3}), text_flags | 0x1000u, {{1, 3, dir32}}}, {".data", body({value, 0, 0, 0}), data_flags, {}}},
                          {{".text", 0, 1, static_symbol}, auxiliary, {"_f", 0, 1, external, function_type}, {"_cnt", 0, 2, static_symbol}});
        const auto symbols = std::to_integer<std::size_t>(bytes[8]) | std::to_integer<std::size_t>(bytes[9]) << 8;
        bytes[symbols + 17] = std::byte{1};
        return bytes;
    };
    for (const bool owned : {false, true}) {
        OwnStatics fixture;
        if (owned) fixture.own("cnt", "unit", "a.obj");
        const auto root = fixture.save("inline");
        const auto any = image_report(root, folder(root, "any", {{"a.obj", copy(2, 0)}, {"b.obj", copy(2, 1)}, {"c.obj", copy(2, 2)}}));
        for (const auto* object : {"a.obj", "b.obj", "c.obj"})
            need(row(any, "_f", object).at("state") == "matched" && row(any, "_f", object).at("strict_percent") == 100,
                 "A copy of an inline function differs because of its static", &row(any, "_f", object));
        need(row(any, "_f", "b.obj").at("annotations").dump().find("the linker keeps one") != std::string::npos, "The copy has no note", &row(any, "_f", "b.obj"));
        // One definition only: a function that is not inline is in a COMDAT of its own too (/Gy).
        const auto one = image_report(root, folder(root, "one", {{"a.obj", OwnStatics::reads("_g")}, {"b.obj", copy(1, 1)}}));
        need(row(one, "_f").at("state") == (owned ? "differing" : "incomplete"), "A function that only one object can have counts as a copy", &row(one, "_f"));
    }
}
// The linker can fold two equal functions, and the name of the other one is as good.
TEST_CASE(a_static_function_that_the_linker_can_fold_is_not_certainly_another_one)
{
    OwnStatics fixture;
    auto& original = fixture.original;
    original.function("help", "_help", 0x1040, 3);
    original.symbol("help").binding = SymbolBinding::Local;
    original.put(0x1000, {0xe8, 0, 0, 0, 0, 0xc3});
    original.put_word(0x1001, 0x1040 - 0x1005);
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    fixture.own("help", "unit", "c.obj", SectionKind::Code);
    const auto root = fixture.save("fold");
    const auto calls = [](const char* name, bool comdat, unsigned first) {
        return coff({{".text", body({0xe8, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 2, rel32}}}, {".text", body({first, 0xc0, 0xc3}), text_flags | (comdat ? 0x1000u : 0u), {}}},
                    {{name, 0, 1, external, function_type}, {".text", 0, 2, static_symbol}, {"_help", 0, 2, static_symbol, function_type}});
    };
    const auto folded = image_report(root, folder(root, "folded", {{"e.obj", calls("_f", true, 0x33)}, {"c.obj", calls("_x", true, 0x31)}}));
    need(row(folded, "_f").at("strict_percent") == 100 && row(folded, "_f").at("annotations").dump().find("nothing shows whether the static _help") != std::string::npos,
         "A function that the linker can fold is certainly another one", &row(folded, "_f"));
    const auto apart = image_report(root, folder(root, "apart", {{"e.obj", calls("_f", false, 0x33)}, {"c.obj", calls("_x", false, 0x31)}}));
    need(row(apart, "_f").at("state") == "differing", "A static function of another module matches", &row(apart, "_f"));
}
// One comparison knows no other object, so two modules that own the name are no more doubt than one.
TEST_CASE(a_single_comparison_with_owned_statics_is_complete)
{
    OwnStatics fixture;
    fixture.original.data("cnt-2", "_cnt", 0x3088, 4);
    fixture.own("cnt", "unit", "a.obj");
    fixture.own("cnt-2", "second", "b.obj");
    const auto root = fixture.save("single");
    testing::PdbDiffFixture::write(root / "a.obj", OwnStatics::reads("_f"));
    const auto single = cli_json(fixture.scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "a.obj").string()});
    need(single.at("complete") == true && single.at("strict_percent") == 100, "Statics with modules leave a single comparison open", &single);
    need(single.dump().find("nothing shows whether the static _cnt") != std::string::npos, "The single comparison has no note", &single);
}
TEST_CASE(create_module_offers_a_function_whose_static_is_not_proven)
{
    OwnStatics fixture;
    const auto root = fixture.save("offer");
    const auto objects = folder(root, "objects", {{"a.obj", OwnStatics::reads("_f")}, {"b.obj", OwnStatics::reads("_g")}});
    need(row(image_report(root, objects), "_f").at("state") == "incomplete", "The fixture should leave the static open");
    const auto file = (root / "preview.json").string();
    const auto run = diffzilla::spec::run_cli(fixture.scratch, {"create-module", (root / "project").string(), "--image", (root / "original.exe").string(),
        "--rebuilt-root", objects.string(), "--object", "a.obj", "--preview", "--preview-file", file});
    need(run.status == 0, "Create module refuses the object");
    std::ifstream in(file, std::ios::binary);
    const auto preview = Json::parse(in);
    const auto& rows = preview.at("objects")[0].at("review_rows");
    const auto f = std::ranges::find_if(rows, [](const auto& item) { return item.dump().find("\"_f\"") != std::string::npos; });
    need(f != rows.end() && f->at("selectable") == true && f->at("ticked") == true, "Create module doesn't offer a function that was compared to the end", &preview);
    need(preview.dump().find("could not be compared to the end") == std::string::npos, "Create module says that the comparison didn't finish", &preview);
}
// _f of a.obj and _g of b.obj each call their own static _help, which reads their own _cnt and _tab. The mapping has the
// names of a.obj's three.
struct TwoHelpers {
    OwnStatics fixture;
    Original& original = fixture.original;
    explicit TwoHelpers(std::uint32_t g_calls = 0x1050)
    {
        for (const auto& [at, help, cnt, tab] : {std::array{0x1000u, 0x1040u, 0x3084u, 0x3090u}, std::array{0x1010u, 0x1050u, 0x3088u, 0x3094u}}) {
            original.put(at, {0xe8, 0, 0, 0, 0, 0xc3});
            original.put(help, {0xa1, 0, 0, 0, 0, 0x03, 0x05, 0, 0, 0, 0, 0xc3});
            original.put_word(help + 1, original.base() + cnt);
            original.put_word(help + 7, original.base() + tab);
        }
        original.put_word(0x1001, 0x1040 - 0x1005);
        original.put_word(0x1011, g_calls - 0x1015);
        original.put_word(0x3084, 0);
        original.put_word(0x3090, 7);
        original.put_word(0x3094, 9);
        original.symbol("cnt").binding = SymbolBinding::Local;
        original.data("tab", "_tab", 0x3090, 4, SymbolBinding::Local);
        original.function("help", "_help", 0x1040, 12);
        original.symbol("help").binding = SymbolBinding::Local;
        original.project.image.sha256 = parse_pe(original.bytes).sha256();
    }
    static std::vector<std::byte> object(const char* name, unsigned tab)
    {
        return coff({{".text", body({0xe8, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xa1, 0, 0, 0, 0, 0x03, 0x05, 0, 0, 0, 0, 0xc3}),
                      text_flags, {{1, 1, rel32}, {17, 2, dir32}, {23, 3, dir32}}}, {".data", body({0, 0, 0, 0, tab, 0, 0, 0}), data_flags, {}}},
                    {{name, 0, 1, external, function_type}, {"_help", 16, 1, static_symbol, function_type}, {"_cnt", 0, 2, static_symbol}, {"_tab", 4, 2, static_symbol}});
    }
    fs::path root, objects;
    void save(std::string_view name, std::initializer_list<std::pair<const char*, std::vector<std::byte>>> files)
    {
        root = fixture.save(name);
        objects = folder(root, "objects", files);
    }
    diffzilla::spec::Run create(std::vector<std::string> extra)
    {
        std::vector<std::string> arguments{"create-module", (root / "project").string(), "--image", (root / "original.exe").string(),
                                           "--rebuilt-root", objects.string(), "--all"};
        arguments.insert(arguments.end(), extra.begin(), extra.end());
        return diffzilla::spec::run_cli(fixture.scratch, arguments);
    }
    Json preview()
    {
        fs::remove(root / "preview.json");
        const auto run = create({"--preview", "--preview-file", (root / "preview.json").string()});
        need(run.status == 0, run.output.c_str());
        std::ifstream in(root / "preview.json", std::ios::binary);
        return Json::parse(in);
    }
};
Json offered(const Json& preview, const char* object, const char* name)
{
    for (const auto& entry : preview.at("objects"))
        if (entry.at("object").get<std::string>().ends_with(object))
            for (const auto& item : entry.at("review_rows"))
                if (item.at("object_name") == name) return item;
    need(false, "The preview has no such row", &preview);
    return {};
}
TEST_CASE(create_module_gives_a_static_of_two_objects_to_the_one_whose_functions_use_it)
{
    TwoHelpers world;
    world.save("own", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", TwoHelpers::object("_g", 9)}});
    const auto preview = world.preview();
    for (const auto* name : {"_f", "_help", "_cnt", "_tab"}) {
        const auto item = offered(preview, "a.obj", name);
        need(item.at("selectable") == true && item.at("ticked") == true && item.at("after") == 100, "The object's own static isn't offered", &item);
    }
    for (const auto* name : {"_help", "_cnt", "_tab"}) {
        const auto item = offered(preview, "b.obj", name);
        need(item.at("selectable") == false && item.at("ticked") == false, "The static of another object is offered", &item);
        need(item.at("reason").get<std::string>().ends_with(std::string(name) + " is a static in several objects. Give it an allocation in the module of its object."),
             "The row doesn't say what to do", &item);
    }
    // A static alone is refused: only the function shows whose it is.
    auto edited = preview;
    for (auto& object : edited.at("objects"))
        for (auto& item : object.at("review_rows")) item["ticked"] = item.at("object_name") == "_cnt" && item.at("selectable") == true;
    std::ofstream(world.root / "alone.json", std::ios::binary) << edited.dump();
    const auto alone = world.create({"--apply", "--include-ticked", (world.root / "alone.json").string()});
    need(alone.status != 0 && alone.output.find("Add it together with a function that uses it") != std::string::npos, alone.output.c_str());
    const auto applied = world.create({"--apply"});
    need(applied.status == 0, applied.output.c_str());
    const auto report = image_report(world.root, world.objects);
    for (const auto* name : {"_f", "_help", "_cnt", "_tab"})
        need(row(report, name, "a.obj").at("state") == "matched" && row(report, name, "a.obj").at("strict_percent") == 100,
             "A symbol of the module isn't matched", &row(report, name, "a.obj"));
}
// The statics of the objects of `world` that Create module offers, as "a.obj:_cnt".
std::set<std::string> offered_statics(TwoHelpers& world)
{
    std::set<std::string> out;
    const auto preview = world.preview();
    for (const auto& entry : preview.at("objects"))
        for (const auto& item : entry.at("review_rows")) {
            const auto name = item.at("object_name").get<std::string>();
            if (name != "_help" && name != "_cnt" && name != "_tab") continue;
            need(item.at("selectable") == item.at("ticked"), "A static is offered without its tick", &item);
            if (item.at("ticked") == true) out.insert(fs::path(entry.at("object").get<std::string>()).filename().string() + ":" + name);
        }
    return out;
}
TEST_CASE(create_module_offers_no_static_that_two_objects_lead_to)
{
    {
        // Both functions read one address, so nothing shows whose it is.
        TwoHelpers world;
        world.original.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3});
        world.original.put(0x1010, {0xa1, 0, 0, 0, 0, 0xc3});
        for (const auto at : {0x1001u, 0x1011u}) world.original.put_word(at, world.original.base() + 0x3084);
        world.original.project.image.sha256 = parse_pe(world.original.bytes).sha256();
        world.save("both", {{"a.obj", OwnStatics::reads("_f")}, {"b.obj", OwnStatics::reads("_g")}});
        need(offered_statics(world).empty(), "A static that two objects read is offered", nullptr);
        // _g leads there too, but your object has other code after it.
        world.save("differs", {{"a.obj", OwnStatics::reads("_f")}, {"b.obj", OwnStatics::reads("_g", 0, 0x90)}});
        need(offered_statics(world).empty(), "A static that a differing function reads is offered", nullptr);
    }
    {
        // The linker folded the two copies of the static function.
        TwoHelpers world(0x1040);
        world.save("folded", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", TwoHelpers::object("_g", 7)}});
        need(offered_statics(world).empty(), "A folded function gives its statics to an object", nullptr);
    }
    {
        // The same function in two objects, such as one that was renamed.
        TwoHelpers world;
        world.save("equal", {{"a.obj", TwoHelpers::object("_f", 7)}, {"old.obj", TwoHelpers::object("_f", 7)}});
        need(offered_statics(world).empty(), "One of two equal objects gets the statics", nullptr);
    }
}
TEST_CASE(create_module_offers_a_shared_static_without_contents)
{
    TwoHelpers world;
    auto& original = world.original;
    testing::put32(original.bytes, testing::SyntheticPe::section_table + 2 * 40 + 8, 0x400);
    original.project.sections.back().end = 0x3400;
    original.symbol("cnt").rva = Rva{0x3300};
    original.symbol("cnt").size.reset();
    original.put_word(0x1041, original.base() + 0x3300);
    original.put_word(0x1051, original.base() + 0x3304);
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto object = [](const char* name, unsigned tab) {
        return coff({{".text", body({0xe8, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xa1, 0, 0, 0, 0, 0x03, 0x05, 0, 0, 0, 0, 0xc3}),
                      text_flags, {{1, 1, rel32}, {17, 2, dir32}, {23, 3, dir32}}}, {".data", body({tab, 0, 0, 0}), data_flags, {}}, {".bss", body({0, 0, 0, 0}), 0xc0300080, {}}},
                    {{name, 0, 1, external, function_type}, {"_help", 16, 1, static_symbol, function_type}, {"_cnt", 0, 3, static_symbol}, {"_tab", 0, 2, static_symbol}});
    };
    world.save("bss", {{"a.obj", object("_f", 7)}, {"b.obj", object("_g", 9)}});
    need(offered_statics(world) == std::set<std::string>{"a.obj:_cnt", "a.obj:_help", "a.obj:_tab"}, "A static without contents isn't offered", nullptr);
}
TEST_CASE(create_module_offers_a_shared_static_only_with_equal_contents)
{
    TwoHelpers world;
    world.save("contents", {{"a.obj", TwoHelpers::object("_f", 8)}, {"b.obj", TwoHelpers::object("_g", 9)}});
    need(offered_statics(world) == std::set<std::string>{"a.obj:_cnt", "a.obj:_help"}, "The contents of a static don't count", nullptr);
}
TEST_CASE(create_module_leaves_a_shared_static_that_another_module_uses)
{
    TwoHelpers world;
    world.fixture.own("help", "other", "c.obj", SectionKind::Code);
    world.save("owned-user", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", TwoHelpers::object("_g", 9)}});
    need(offered_statics(world).empty(), "A static is offered through a function of another module", nullptr);
    TwoHelpers linked;
    linked.original.function("z", "_z", 0x1060, 6);
    linked.fixture.own("z", "other", "c.obj", SectionKind::Code);
    linked.original.put(0x1060, {0xa1, 0, 0, 0, 0, 0xc3});
    linked.original.put_word(0x1061, linked.original.base() + 0x3084);
    linked.original.project.image.sha256 = parse_pe(linked.original.bytes).sha256();
    linked.original.project.references.push_back({"field", "z-bytes", Rva{0x1061}, RelocationKind::Dir32, "cnt", 0, Rva{0x3084}, ReferenceState::Accepted});
    linked.save("reference", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", TwoHelpers::object("_g", 9)}});
    need(offered_statics(linked) == std::set<std::string>{"a.obj:_help", "a.obj:_tab"}, "A static that another module uses is offered", nullptr);
}
// The last bytes of an object are its string table, so this one can't be read.
std::vector<std::byte> cut_off(std::vector<std::byte> object)
{
    object.resize(object.size() - 20);
    return object;
}
TEST_CASE(create_module_leaves_what_an_unreadable_object_can_own_to_you)
{
    // _cnt is at the address that _g reads. _f reads another one.
    const auto variable = [](const char* function, unsigned storage) {
        return coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, dir32}}}, {".data", body({0, 0, 0, 0}), data_flags, {}}},
                    {{function, 0, 1, external, function_type}, {"_cnt", 0, 2, static_cast<std::uint8_t>(storage)}});
    };
    for (const bool local : {true, false}) {
        TwoHelpers world;
        world.original.put(0x1000, {0xa1, 0, 0, 0, 0, 0xc3});
        world.original.put(0x1010, {0xa1, 0, 0, 0, 0, 0xc3});
        world.original.put_word(0x1001, world.original.base() + 0x3088);
        world.original.put_word(0x1011, world.original.base() + 0x3084);
        if (!local) world.original.symbol("cnt").binding = SymbolBinding::External;
        world.original.project.image.sha256 = parse_pe(world.original.bytes).sha256();
        const auto a = variable("_f", local ? static_symbol : external), b = variable("_g", local ? static_symbol : external);
        world.save(local ? "static" : "external", {{"a.obj", a}, {"b.obj", cut_off(b)}});
        const auto preview = world.preview();
        const auto item = offered(preview, "a.obj", "_cnt");
        need(item.at("selectable") == true && item.at("ticked") == false && item.at("code") == "owner-not-certain" && item.at("score_drops") == false
                 && item.at("reason").get<std::string>().find("b.obj, which could not be read") != std::string::npos,
             "The variable of an unreadable object is ticked for another", &item);
        need(offered(preview, "a.obj", "_f").at("ticked") == false, "A function that differs is certain", nullptr);
        need(world.create({"--apply"}).status == 0, "Apply without a certain row failed", nullptr);
        const auto written = load_project(world.root / "project");
        need(written.contributions.size() == world.original.project.contributions.size(), "Apply gave the variable a module", nullptr);
        // You can still decide.
        auto edited = world.preview();
        for (auto& object : edited.at("objects"))
            for (auto& entry : object.at("review_rows")) entry["ticked"] = entry.at("object_name") == "_cnt" && entry.at("selectable") == true;
        std::ofstream(world.root / "ticked.json", std::ios::binary) << edited.dump();
        const std::vector<std::string> apply{"--apply", "--include-ticked", (world.root / "ticked.json").string()};
        // b.obj can be read now, or is gone.
        const auto broken = world.objects / "b.obj", away = world.root / "away.obj";
        fs::rename(broken, away);
        for (const bool there : {false, true}) {
            if (there) testing::PdbDiffFixture::write(broken, b);
            for (const auto& arguments : {apply, std::vector<std::string>{"--apply"}}) {
                const auto stale = world.create(arguments);
                need(stale.status != 0 && stale.output.find("b.obj could not be read, and changed or moved after the comparison. Compare the objects and preview Create module again.") != std::string::npos,
                     "Apply used a preview without the changed file: " + stale.output);
            }
        }
        fs::remove(broken);
        fs::rename(away, broken);
        const auto chosen = world.create(apply);
        need(chosen.status == 0, "A ticked row was refused: " + chosen.output);
        need(load_project(world.root / "project").contributions.size() == written.contributions.size() + 1, "The ticked variable has no module", nullptr);
    }
}
TEST_CASE(create_module_ticks_a_matching_function_beside_an_unreadable_object)
{
    // Two objects have _cnt, and the functions of a.obj and of the unreadable b.obj lead to it.
    TwoHelpers world;
    for (const auto at : {0x1000u, 0x1010u}) {
        world.original.put(at, {0xa1, 0, 0, 0, 0, 0xc3});
        world.original.put_word(at + 1, world.original.base() + 0x3084);
    }
    world.original.project.image.sha256 = parse_pe(world.original.bytes).sha256();
    world.save("three", {{"a.obj", OwnStatics::reads("_f")}, {"b.obj", cut_off(OwnStatics::reads("_g"))}, {"c.obj", OwnStatics::reads("_h")}});
    const auto preview = world.preview();
    for (const auto* object : {"a.obj", "c.obj"})
        need(offered(preview, object, "_cnt").at("selectable") == false, "A static of three objects is offered", &preview);
    need(offered(preview, "a.obj", "_f").at("ticked") == true, "A function with the original's bytes isn't certain", &preview);
    // A static function can be in any object.
    TwoHelpers own;
    own.save("own", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", cut_off(TwoHelpers::object("_g", 9))}});
    const auto statics = own.preview();
    need(offered(statics, "a.obj", "_f").at("ticked") == true, "An external function isn't certain", &statics);
    for (const auto* name : {"_help", "_cnt", "_tab"}) {
        const auto item = offered(statics, "a.obj", name);
        need(item.at("selectable") == true && item.at("ticked") == false && item.at("code") == "owner-not-certain", "A static is certain", &item);
    }
    const auto applied = own.create({"--apply"});
    need(applied.status == 0, applied.output.c_str());
    const auto checked = diffzilla::spec::run_cli(own.fixture.scratch, {"check", (own.root / "project").string(), "--image", (own.root / "original.exe").string()});
    need(checked.status == 0, checked.output.c_str());
    for (const auto& symbol : load_project(own.root / "project").symbols)
        need(symbol.contribution_id.empty() == (symbol.name != "_f"), "Apply gave a module to " + symbol.name);
}
TEST_CASE(a_function_without_a_module_does_not_use_the_static_of_another_object)
{
    for (const bool local : {false, true}) {
        OwnStatics fixture;
        fixture.own("cnt", "unit", "a.obj");
        if (local) fixture.original.symbol("cnt").binding = SymbolBinding::Local;
        const auto root = fixture.save("owned");
        const auto a = OwnStatics::reads("_f"), b = OwnStatics::reads("_g", 1);
        const auto report = image_report(root, folder(root, "both", {{"a.obj", a}, {"b.obj", b}}));
        need(row(report, "_f").at("strict_percent") == 100 && row(report, "_f").at("state") == "matched", "The module's own object doesn't match", &row(report, "_f"));
        need(row(report, "_g").at("state") == "differing" && row(report, "_g").at("strict_percent").get<double>() < 100,
             "The static of another object matches the module's", &row(report, "_g"));
        // Nothing here is known to be the module's object.
        const auto alone = image_report(root, folder(root, "alone", {{"b.obj", b}}));
        need(row(alone, "_g").at("strict_percent") == 100 && row(alone, "_g").dump().find("nothing shows whether the static _cnt of your object is that one") != std::string::npos,
             "The report doesn't say that the module's object is not known", &row(alone, "_g"));
        testing::PdbDiffFixture::write(root / "b.obj", b);
        const auto single = cli_json(fixture.scratch, root, {"--symbol", "_g", "--rebuilt-object", (root / "b.obj").string()});
        need(single.dump().find("nothing shows whether the static _cnt of your object is that one") != std::string::npos,
             "The single comparison doesn't say that the module's object is not known", &single);
        fixture.own("g", "second", "b.obj", SectionKind::Code);
        fixture.original.project.references.push_back({"field", "g-bytes", Rva{0x1011}, RelocationKind::Dir32, "cnt", 0, Rva{0x3084}, ReferenceState::Accepted});
        const auto settled = fixture.save("settled");
        const auto after = image_report(settled, folder(settled, "both", {{"a.obj", a}, {"b.obj", b}}));
        need(row(after, "_g").at("strict_percent") == row(report, "_g").at("strict_percent")
                 && row(after, "_g").at("code_only_percent") == row(report, "_g").at("code_only_percent"), "The module of the function changes its score", &row(after, "_g"));
        testing::PdbDiffFixture::write(settled / "b.obj", b);
        const auto why = cli_json(fixture.scratch, settled, {"--symbol", "_g", "--rebuilt-object", (settled / "b.obj").string()});
        need(why.dump().find("belongs to the module of another object") != std::string::npos, "The row of a function with a module doesn't say why", &why);
    }
}
TEST_CASE(a_static_with_several_symbols_of_its_name_is_not_a_certain_match)
{
    OwnStatics fixture(0x3084, 0x3088);
    fixture.original.data("cnt-2", "_cnt", 0x3088, 4);
    const auto root = fixture.save("two");
    const auto both = coff({{".text", body({0xa1, 0, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xa1, 0, 0, 0, 0, 0xc3}), text_flags,
                             {{1, 2, dir32}, {17, 2, dir32}}}, {".data", body({0, 0, 0, 0}), data_flags, {}}},
                           {{"_f", 0, 1, external, function_type}, {"_g", 16, 1, external, function_type}, {"_cnt", 0, 2, static_symbol}});
    const auto one = image_report(root, folder(root, "one", {{"a.obj", both}}));
    for (const auto* name : {"_f", "_g"})
        need(row(one, name).at("state") == "incomplete" && row(one, name).at("diagnostics").dump().find("2 symbols named _cnt") != std::string::npos,
             "One static matches two symbols", &row(one, name));
    testing::PdbDiffFixture::write(root / "a.obj", both);
    const auto single = cli_json(fixture.scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "a.obj").string()});
    need(single.at("complete") == false && single.dump().find("2 symbols named _cnt") != std::string::npos, "The single comparison is certain", &single);

    // The first is another module's, so the static of an object without a module can only be the second.
    fixture.own("cnt", "other", "other.obj");
    fixture.original.symbol("cnt").binding = SymbolBinding::Local;
    const auto owned = fixture.save("other");
    const auto report = image_report(owned, folder(owned, "objects", {{"a.obj", both}, {"other.obj", one_int("_table", external)}}));
    need(row(report, "_f").at("state") == "differing", "A static matches that of another module", &row(report, "_f"));
    need(row(report, "_g").at("state") == "matched", "The only symbol left differs", &row(report, "_g"));
}
TEST_CASE(copies_of_one_static_are_no_rivals)
{
    OwnStatics fixture;
    auto& original = fixture.original;
    original.function("help", "_help", 0x1040, 3);
    original.symbol("help").binding = SymbolBinding::Local;
    for (const auto at : {0x1000u, 0x1010u}) {
        original.put(at, {0xe8, 0, 0, 0, 0, 0xc3});
        original.put_word(at + 1, 0x1040 - (at + 5));
    }
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto root = fixture.save("folded");
    const auto calls = [](const char* name, unsigned first = 0x33) {
        return coff({{".text", body({0xe8, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 3, rel32}}}, {".text", body({first, 0xc0, 0xc3}), text_flags | 0x1000u, {}}},
                    {{".text", 0, 1, static_symbol}, {name, 0, 1, external, function_type}, {".text", 0, 2, static_symbol}, {"_help", 0, 2, static_symbol, function_type}});
    };
    const auto same = image_report(root, folder(root, "same", {{"a.obj", calls("_f")}, {"b.obj", calls("_g")}}));
    for (const auto* name : {"_f", "_g"})
        need(row(same, name).at("state") == "matched", "Two copies of a function that the linker folds are rivals", &row(same, name));
    const auto other = image_report(root, folder(root, "other", {{"a.obj", calls("_f")}, {"b.obj", calls("_g", 0x31)}}));
    need(row(other, "_f").at("state") == "incomplete", "Two different statics are both certain", &row(other, "_f"));

    // A second copy of one object, such as one of an older build folder.
    OwnStatics copies;
    copies.own("f", "unit", "a.obj", SectionKind::Code);
    copies.original.project.references.push_back({"field", "f-bytes", Rva{0x1001}, RelocationKind::Dir32, "cnt", 0, Rva{0x3084}, ReferenceState::Accepted});
    const auto where = copies.save("copies");
    const auto a = OwnStatics::reads("_f");
    const auto copied = image_report(where, folder(where, "copied", {{"a.obj", a}, {"copy.obj", a}}));
    need(row(copied, "_f", "a.obj").at("state") == "matched", "A copy of the object is a rival", &row(copied, "_f", "a.obj"));
    const auto rivals = image_report(where, folder(where, "rivals", {{"a.obj", a}, {"b.obj", OwnStatics::reads("_x")}, {"c.obj", OwnStatics::reads("_y")},
        {"d.obj", OwnStatics::reads("_z")}}));
    need(row(rivals, "_f").at("state") == "incomplete" && row(rivals, "_f").at("diagnostics").dump().find("b.obj, c.obj and 1 more object have a static") != std::string::npos,
         "The row doesn't say which objects have the static", &row(rivals, "_f"));
}
// Something else that differs is certain, whatever the static is.
TEST_CASE(a_function_that_differs_elsewhere_is_not_incomplete_because_of_a_static)
{
    OwnStatics fixture;
    const auto root = fixture.save("differs");
    const auto report = image_report(root, folder(root, "objects", {{"a.obj", OwnStatics::reads("_f", 0, 0xcb)}, {"b.obj", OwnStatics::reads("_g")}}));
    need(row(report, "_f").at("state") == "differing" && row(report, "_f").at("analysis_complete") == true, "A certain difference is incomplete", &row(report, "_f"));
    need(row(report, "_g").at("state") == "incomplete", "The other function is certain", &row(report, "_g"));
}
// Saved rows are used again after a module gets another name, so they don't have it.
TEST_CASE(reasons_about_statics_have_no_module_name)
{
    OwnStatics fixture;
    fixture.own("cnt", "unit", "a.obj");
    fixture.original.symbol("cnt").binding = SymbolBinding::Local;
    const auto root = fixture.save("names");
    const auto uses = coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0}), data_flags, {{0, 1, dir32}}}}, {{"_pointer", 0, 1, external}, {"_cnt", 0, 0, external}});
    fixture.original.put_word(0x3090, fixture.original.base() + 0x3084);
    fixture.original.data("pointer", "_pointer", 0x3090, 4);
    fixture.original.project.image.sha256 = parse_pe(fixture.original.bytes).sha256();
    const auto pointed = fixture.save("pointed");
    const auto report = image_report(pointed, folder(pointed, "objects", {{"p.obj", uses}, {"b.obj", OwnStatics::reads("_g")}, {"a.obj", OwnStatics::reads("_f", 2)}}));
    const auto reasons = row(report, "_pointer").at("annotations").dump() + row(report, "_g").dump();
    need(reasons.find("the mapping says it is a static") != std::string::npos, "The fixture gives no reason", &row(report, "_pointer"));
    need(reasons.find("The unit module") == std::string::npos, "A reason has the name of a module", &row(report, "_pointer"));
}
// The original's call has no relocation in the mapping, so only its address says what it calls.
TEST_CASE(the_object_chooses_between_statics_of_one_name)
{
    TwoHelpers world;
    auto& original = world.original;
    original.function("help-b", "_help", 0x1050, 12);
    original.symbol("help-b").binding = SymbolBinding::Local;
    world.fixture.own("help", "first", "a.obj", SectionKind::Code);
    world.fixture.own("help-b", "second", "sub/b.obj", SectionKind::Code);
    world.save("same-name", {{"a.obj", TwoHelpers::object("_f", 7)}, {"b.obj", TwoHelpers::object("_g", 9)}, {"c.obj", TwoHelpers::object("_h", 9)}});
    fs::create_directories(world.objects / "sub");
    fs::rename(world.objects / "b.obj", world.objects / "sub" / "b.obj");
    const auto start = [&](const fs::path& object) {
        return cli_json(world.fixture.scratch, world.root, {"--symbol", "_help", "--rebuilt-object", object.string()}).at("target_rva").get<std::uint32_t>();
    };
    need(start(world.objects / "a.obj") == 0x1040 && start(world.objects / "sub" / "b.obj") == 0x1050, "Another module's symbol was compared", nullptr);
    const auto other = diffzilla::spec::run_cli(world.fixture.scratch, {"diff", (world.root / "project").string(), "--image", (world.root / "original.exe").string(),
        "--symbol", "_help", "--rebuilt-object", (world.objects / "c.obj").string()});
    need(other.status != 0 && other.output.find("Several modules have a symbol with this name. Choose the module, or the symbol by its ID") != std::string::npos,
         "An object of neither module chose a symbol: " + other.output);
    const auto compare = [&](const fs::path& object) {
        return diffzilla::spec::run_cli(world.fixture.scratch, {"diff", (world.root / "project").string(), "--image", (world.root / "original.exe").string(),
            "--symbol", "_help", "--rebuilt-object", object.string()});
    };
    const auto ending = world.root / "other" / "a.obj";
    fs::create_directories(ending.parent_path());
    fs::copy_file(world.objects / "a.obj", ending);
    const auto note = std::string("was chosen, because the object's path ends with a.obj");
    need(compare(ending).output.find(note) != std::string::npos, "The comparison doesn't say which module the path chose");
    // With a folder for the objects, each module has one file.
    std::ofstream(world.root / "project" / "diff.toml", std::ios::binary) << "schema_version = 1\nrebuilt_root = \"../objects\"\n";
    const auto elsewhere = compare(ending);
    need(elsewhere.status != 0 && elsewhere.output.find("Several modules have a symbol with this name.") != std::string::npos,
         "An object with the name of a module's object was taken for it: " + elsewhere.output);
    const auto own = compare(world.objects / "a.obj");
    need(own.output.find("Several modules") == std::string::npos && start(world.objects / "a.obj") == 0x1040 && start(world.objects / "sub" / "b.obj") == 0x1050,
         "The configured object isn't its module's: " + own.output);
}
TEST_CASE(a_call_to_a_static_of_another_module_says_why_it_differs)
{
    OwnStatics fixture;
    auto& original = fixture.original;
    original.function("help", "_help", 0x1040, 3);
    original.put(0x1000, {0xe8, 0, 0, 0, 0, 0xc3});
    original.put_word(0x1001, 0x1040 - 0x1005);
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    fixture.own("f", "unit", "a.obj", SectionKind::Code);
    fixture.own("help", "other", "other.obj", SectionKind::Code);
    original.symbol("help").binding = SymbolBinding::Local;
    const auto root = fixture.save("call");
    testing::PdbDiffFixture::write(root / "a.obj", coff({{".text", body({0xe8, 0, 0, 0, 0, 0xc3}), text_flags, {{1, 1, rel32}}}},
        {{"_f", 0, 1, external, function_type}, {"_help", 0, 0, external, function_type}}));
    const auto single = cli_json(fixture.scratch, root, {"--symbol", "_f", "--rebuilt-object", (root / "a.obj").string()});
    need(single.at("strict_percent").get<double>() < 100, "An external matches a static", &single);
    need(single.dump().find("the mapping says it is a static") != std::string::npos, "The row doesn't say why", &single);
}
namespace {
// The end of _f is asked about. It has a jump, so the search for its code alone doesn't settle its end:
//   0x1000 _f: test eax,eax; je 0x1008; xor eax,eax; jmp 0x100a; 0x1008: mov eax,ecx; 0x100a: ret; nop
//   0x100c _g: xor eax,eax; ret; nop
//   0x1010 _h: call _g; ret; mov eax,eax
//   0x1018 _k: ret
struct Ends : Original {
    std::string toolchain = "watcom10.6";
    explicit Ends(fs::path where) : Original(std::move(where))
    {
        for (std::uint32_t at = 0x1000; at < 0x1060; at += 4) put_word(at, 0);
        put(0x1000, {0x85, 0xc0, 0x74, 4, 0x33, 0xc0, 0xeb, 2, 0x8b, 0xc1, 0xc3, 0x90});
        put(0x100c, {0x33, 0xc0, 0xc3, 0x90});
        branch(0x1010, 0xe8, 0x100c);
        put(0x1015, {0xc3, 0x8b, 0xc0});
        put(0x1018, {0xc3});
        symbol("g").rva = Rva{0x100c};
        symbol("h").rva = Rva{0x1010};
        function("k", "_k", 0x1018);
    }
    void branch(std::uint32_t rva, unsigned op, std::uint32_t target)
    {
        put(rva, {op});
        put_word(rva + 1, target - (rva + 5));
    }
    // One module's code from 0x1000 up to here. Code analysis then goes past the names inside.
    void owned(std::uint32_t size)
    {
        const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
        project.modules = {{"unit", "Unit", "a.obj", "modules/unit.toml"}};
        project.contributions = {{"code", "unit", text, Rva{0x1000}, size, SectionKind::Code, 1}};
    }
    // Base relocations in the pages at 0x1000 and 0x3000.
    void relocations(std::vector<std::uint32_t> fields)
    {
        std::uint32_t at = 0x2100;
        for (const auto page : {0x1000u, 0x3000u}) {
            std::vector<std::uint32_t> here;
            for (const auto field : fields)
                if ((field & ~0xfffu) == page) here.push_back(0x3000 | (field & 0xfff));
            if (here.size() % 2) here.push_back(0);
            put_word(at, page);
            put_word(at + 4, static_cast<std::uint32_t>(8 + here.size() * 2));
            for (std::size_t n = 0; n < here.size(); n += 2) put_word(static_cast<std::uint32_t>(at + 8 + n * 2), here[n] | here[n + 1] << 16);
            at += static_cast<std::uint32_t>(8 + here.size() * 2);
        }
        testing::put32(bytes, testing::SyntheticPe::directories + 5 * 8, 0x2100);
        testing::put32(bytes, testing::SyntheticPe::directories + 5 * 8 + 4, at - 0x2100);
    }
    void finish()
    {
        project.toolchain = toolchain;
        project.image.sha256 = parse_pe(bytes).sha256();
        derive_format_state(project);
    }
    d::OriginalEndAnswer ask(std::uint32_t end = 0x100b) { return ask_at(0x1000, end); }
    d::OriginalEndAnswer ask_at(std::uint32_t begin, std::uint32_t end, std::optional<std::uint32_t> entry = {})
    {
        finish();
        const auto root = save("ends-" + std::to_string(saved++));
        const auto model = load_project_read_view(root / "project");
        const auto image = load_pe(root / "original.exe");
        const Listing listing(model, &image);
        const std::vector<d::OriginalEndQuestion> question{{begin, entry.value_or(begin), end}};
        return d::original_ends(model, image, *listing.table_leads(image), *detail::shared_named_index(model, image), question, same).front();
    }
    std::vector<d::SameFunction> same; // Functions of your objects that the original has unchanged.
    unsigned saved = 0;
};
void need_end(const d::OriginalEndAnswer& answer, d::OriginalEnd expected, const char* message)
{
    if (answer.end != expected)
        std::cerr << "answer " << static_cast<int>(answer.end) << " at " << std::hex << answer.rva << " bytes " << answer.bytes << std::dec << '\n';
    need(answer.end == expected, message);
}
} // namespace

TEST_CASE(the_originals_code_and_the_next_function_prove_an_end)
{
    diffzilla::test::TempDir scratch;
    Ends plain(scratch.path());
    const auto proven = plain.ask();
    need_end(proven, d::OriginalEnd::Proven, "The code of _f ends at 0x100b and the called _g starts after one nop");
    need(proven.fill == 1 && proven.next_rva == 0x100c && proven.next_name == "_g", "The answer should have the fill and the next function");
    // Only the right length is proven.
    for (const std::uint32_t end : {0x1004, 0x1006, 0x1008, 0x100a, 0x100c, 0x100f})
        need(plain.ask(end).end != d::OriginalEnd::Proven, "A wrong length was proven");
    // A call through a pointer comes back. A jump through one can lead anywhere, but this function doesn't go on behind the fill.
    plain.put(0x1004, {0xff, 0xd2});
    need_end(plain.ask(), d::OriginalEnd::Proven, "A call through a pointer doesn't make the end unknown");
    plain.put(0x1004, {0xff, 0xe2});
    need_end(plain.ask(), d::OriginalEnd::Proven, "A jump through a pointer can't lead over the fill, where another function starts");
}

TEST_CASE(an_end_with_something_else_behind_it_is_not_proven)
{
    diffzilla::test::TempDir scratch;
    {
        // The original's function is longer, or a function without a name follows: the same bytes for _f either way.
        Ends unnamed(scratch.path() / "unnamed");
        std::erase_if(unnamed.project.symbols, [](const ProjectSymbol& s) { return s.id == "g"; });
        const auto answer = unnamed.ask();
        need_end(answer, d::OriginalEnd::UnnamedBytes, "Code without a name in front of the next function has to stop the proof");
        need(answer.rva == 0x100c && answer.bytes == 4 && answer.next_name == "_h", "The answer should say where the bytes are");
    }
    {
        Ends runs_on(scratch.path() / "runs-on");
        runs_on.put(0x100a, {0x90});
        need_end(runs_on.ask(), d::OriginalEnd::CodeGoesOn, "Code that runs over the fill doesn't end in front of it");
        need_end(runs_on.ask(0x100a), d::OriginalEnd::CodeGoesOn, "Code that runs into the fill doesn't end in front of it");
    }
    {
        Ends far_jump(scratch.path() / "far");
        far_jump.branch(0x1018, 0xe9, 0x100b);
        need_end(far_jump.ask(), d::OriginalEnd::FillUsed, "A jump into the fill shows that it is code");
    }
    {
        Ends short_jump(scratch.path() / "short");
        short_jump.put(0x1018, {0xeb, 0xf1}); // To 0x100b.
        need_end(short_jump.ask(), d::OriginalEnd::FillUsed, "A short jump into the fill shows that it is code");
    }
    {
        Ends own_jump(scratch.path() / "own");
        own_jump.put(0x1002, {0x74, 7}); // je 0x100b
        need_end(own_jump.ask(), d::OriginalEnd::CodeGoesOn, "The function's own jump into the fill shows that it goes on");
    }
    {
        // Two functions of the original in the length of one of yours. The second has no name, but something calls it.
        Ends two(scratch.path() / "two");
        two.branch(0x1018, 0xe8, 0x1008);
        two.put(0x101d, {0xc3});
        need_end(two.ask(), d::OriginalEnd::InsideUnclear, "A call into the function shows that another one starts there");
    }
    {
        Ends pointer(scratch.path() / "pointer");
        pointer.put_word(0x3084, pointer.base() + 0x1008);
        need_end(pointer.ask(), d::OriginalEnd::StartInside, "A pointer into the function shows that another one can start there");
    }
    {
        Ends other(scratch.path() / "other");
        for (const char* toolchain : {"", "msvc6"}) {
            other.toolchain = toolchain;
            need_end(other.ask(), d::OriginalEnd::NotAsked, "The proof depends on how Watcom lays out code");
        }
    }
}

// A name can be on the end of _f that only other functions jump to. The original has to show that a function starts there.
TEST_CASE(the_next_name_alone_does_not_prove_an_end)
{
    diffzilla::test::TempDir scratch;
    Ends unused(scratch.path());
    unused.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    const auto answer = unused.ask();
    need_end(answer, d::OriginalEnd::NoRelocations, "Nothing refers to the next name");
    need(answer.next_name == "_g", "The answer should say which function nothing refers to");
    unused.branch(0x1010, 0xe9, 0x100c);
    need_end(unused.ask(), d::OriginalEnd::NoRelocations, "A jump can lead to a part of the function in front of it");
    unused.put_word(0x3084, unused.base() + 0x100c);
    unused.relocations({0x3084});
    need_end(unused.ask(), d::OriginalEnd::Proven, "A pointer in data shows that a function starts there");
}

TEST_CASE(jump_tables_of_the_next_function_have_to_be_recorded)
{
    diffzilla::test::TempDir scratch;
    Ends tables(scratch.path());
    // 0x100c two slots; 0x1014 _g: cmp eax,1; ja 0x1021; jmp cs:[eax*4+0x100c]; 0x1021: ret; 0x1022: xor eax,eax; ret
    tables.put_word(0x100c, tables.base() + 0x1021);
    tables.put_word(0x1010, tables.base() + 0x1022);
    tables.put(0x1014, {0x83, 0xf8, 1, 0x77, 8, 0x2e, 0xff, 0x24, 0x85});
    tables.put_word(0x101d, tables.base() + 0x100c);
    tables.put(0x1021, {0xc3, 0x33, 0xc0, 0xc3, 0x8d, 0x40, 0});
    tables.branch(0x1028, 0xe8, 0x1014);
    tables.put(0x102d, {0xc3, 0x8b, 0xc0});
    tables.put(0x1030, {0xc3});
    tables.symbol("g").rva = Rva{0x1014};
    tables.symbol("h").rva = Rva{0x1028};
    tables.symbol("k").rva = Rva{0x1030};
    tables.relocations({0x100c, 0x1010, 0x101d});
    const auto missing = tables.ask();
    need_end(missing, d::OriginalEnd::JumpTables, "Tables that are not recorded read as the end of the function in front of them");
    need(missing.rva == 0x100c && missing.bytes == 8 && missing.next_name == "_g", "The answer should say where the tables are");
    tables.symbol("g").lead = 8;
    const auto recorded = tables.ask();
    need_end(recorded, d::OriginalEnd::Proven, "The function ends in front of the recorded tables");
    need(recorded.fill == 1, "The fill ends where the tables start");
}

// Each case changes one thing that alone has to stop the proof. The code that does it is 0x100 behind _f, where the
// search for short jumps doesn't look.
TEST_CASE(whatever_refers_to_the_fill_or_the_inside_stops_the_proof)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto fresh = [&] { return Ends(scratch.path() / std::to_string(made++)); };
    auto expected = d::OriginalEnd::FillUsed;
    const auto refused = [&](const char* message, auto change) {
        auto ends = fresh();
        change(ends);
        need_end(ends.ask(), expected, message);
    };
    for (const std::uint32_t target : {0x1008u, 0x100bu}) {
        expected = target == 0x1008 ? d::OriginalEnd::InsideUnclear : d::OriginalEnd::FillUsed;
        refused("A call into the fill or the function shows code there", [&](Ends& e) { e.branch(0x1100, 0xe8, target); });
        expected = target == 0x1008 ? d::OriginalEnd::StartInside : d::OriginalEnd::FillUsed;
        refused("A relocated pointer in data into the fill or the function shows code there", [&](Ends& e) {
            e.put_word(0x3084, e.base() + target);
            e.relocations({0x3084});
        });
        refused("Without relocations, an address in data can be a pointer into the fill or the function",
                [&](Ends& e) { e.put_word(0x3084, e.base() + target); });
        for (const bool relocated : {false, true})
            for (const bool reached : {false, true})
                refused("An address in code can be a pointer into the fill or the function", [&](Ends& e) {
                    const std::uint32_t at = reached ? 0x1018 : 0x1100; // push offset target; ret
                    e.put(at, {0x68});
                    e.put_word(at + 1, e.base() + target);
                    e.put(at + 5, {0xc3});
                    if (relocated) e.relocations({at + 1});
                });
    }
    refused("A 32-bit jump into the fill shows code there", [](Ends& e) { e.branch(0x1100, 0xe9, 0x100b); });
    refused("A 32-bit conditional jump into the fill shows code there", [](Ends& e) {
        e.put(0x1100, {0x0f, 0x84});
        e.put_word(0x1102, 0x100bu - 0x1106u);
    });
    // Jumps into the middle of a function are common: Watcom functions share code.
    auto shared = fresh();
    shared.branch(0x1100, 0xe9, 0x1008);
    need_end(shared.ask(), d::OriginalEnd::Proven, "A jump into the function doesn't start another one");
}

TEST_CASE(bytes_that_only_look_like_a_reference_do_not_stop_the_proof)
{
    diffzilla::test::TempDir scratch;
    {
        // 0x1018 _k: mov eax,0xffffeae8; call edx; ret. From its second byte it reads as a call to 0x1008.
        Ends chance(scratch.path() / "chance");
        chance.put(0x1018, {0xb8, 0xe8, 0xea, 0xff, 0xff, 0xff, 0xd2, 0xc3});
        need_end(chance.ask(), d::OriginalEnd::InsideUnclear, "Nothing shows that _k starts at an instruction");
        chance.branch(0x1100, 0xe8, 0x1018);
        need_end(chance.ask(), d::OriginalEnd::Proven, "Bytes inside an instruction are no call");
        // The same for a jump into the fill: 0x1019 + 5 - 0x13 = 0x100b.
        chance.put(0x1018, {0xb8, 0xe9, 0xed, 0xff, 0xff, 0xff, 0xd2, 0xc3});
        need_end(chance.ask(), d::OriginalEnd::Proven, "Bytes inside an instruction are no jump");
    }
    {
        // Really mov al,0xb8; call 0x1008; ret. The wrong name _k is on the second byte, from where the call is an operand.
        Ends wrong(scratch.path() / "wrong");
        wrong.put(0x1018, {0xb0, 0xb8});
        wrong.branch(0x101a, 0xe8, 0x1008);
        wrong.put(0x101f, {0xc3});
        wrong.symbol("k").rva = Rva{0x1019};
        need_end(wrong.ask(), d::OriginalEnd::InsideUnclear, "A wrong name in front of a call can't hide it");
    }
    {
        // Without relocations: the address of 0x1008 is spread over two instructions, or in the middle of one.
        Ends spread(scratch.path() / "spread");
        const auto at = spread.base() + 0x1008;
        spread.branch(0x1100, 0xe8, 0x1018);
        spread.put(0x1018, {0xb8, 0, 0, at & 255, (at >> 8) & 255, (at >> 16) & 255, at >> 24, 0xc3, 0xc3}); // The rest is inc eax; add bl,al.
        need_end(spread.ask(), d::OriginalEnd::Proven, "Bytes of two instructions are no address");
        // mov dword ptr [0x40100800],0
        spread.put(0x1018, {0xc7, 0x05, 0, at & 255, (at >> 8) & 255, (at >> 16) & 255, at >> 24, 0, 0, 0, 0xc3});
        need_end(spread.ask(), d::OriginalEnd::Proven, "Bytes of an address and an immediate are no address");
        spread.put(0x1018, {0xc7, 0x05, 0, 0, 0, 0}); // mov dword ptr [0],0x1008
        spread.put_word(0x101e, at);
        spread.put(0x1022, {0xc3});
        need_end(spread.ask(), d::OriginalEnd::StartInside, "An immediate can be an address");
        spread.put_word(0x101a, at); // mov dword ptr [0x1008],0
        spread.put_word(0x101e, 0);
        need_end(spread.ask(), d::OriginalEnd::StartInside, "An address can have an immediate behind it");
    }
}

TEST_CASE(what_the_mapping_has_around_an_end_has_to_fit)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto refused = [&](d::OriginalEnd expected, const char* message, auto change, std::uint32_t end = 0x100b) {
        Ends ends(scratch.path() / std::to_string(made++));
        change(ends);
        need_end(ends.ask(end), expected, message);
    };
    // The mapping has another function inside.
    refused(d::OriginalEnd::NameInside, "A function inside the range ends the one that is asked about", [](Ends& e) {
        e.function("in", "_in", 0x1008);
        e.owned(0x20);
    });
    refused(d::OriginalEnd::CodeUnread, "A jump into the middle of an instruction shows that the code reads wrong", [](Ends& e) { e.put(0x1003, {1}); });
    refused(d::OriginalEnd::NextOther, "Data follows, so its name says nothing about the function", [](Ends& e) {
        std::erase_if(e.project.symbols, [](const ProjectSymbol& s) { return s.id == "g"; });
        e.data("d", "_d", 0x100c);
    });
    refused(d::OriginalEnd::NextTables, "A function in the fill that starts inside the range by its lead", [](Ends& e) {
        e.put(0x100c, {0x90, 0x90, 0x90, 0x90});
        e.symbol("g").lead = 4;
        e.branch(0x1100, 0xe8, 0x1010);
    });
    refused(d::OriginalEnd::NextTables, "A recorded lead of the next function without a proof", [](Ends& e) {
        e.symbol("g").rva = Rva{0x1010};
        e.symbol("g").lead = 4;
        e.symbol("h").rva = Rva{0x1018};
        e.symbol("k").rva = Rva{0x1020};
        e.put(0x1010, {0x33, 0xc0, 0xc3, 0x90, 0, 0, 0, 0});
        e.branch(0x1018, 0xe8, 0x1010);
    });
    refused(d::OriginalEnd::UnnamedBytes, "The next function is in another section", [](Ends& e) {
        std::erase_if(e.project.symbols, [](const ProjectSymbol& s) { return s.id == "g" || s.id == "h" || s.id == "k"; });
        e.function("far", "_far", 0x3000);
    });
    {
        // The same code in a section that isn't executable, where jumps are not looked for.
        Ends data(scratch.path() / "data");
        data.symbol("f").rva = Rva{0x3100};
        data.put(0x3100, {0x33, 0xc0, 0xc3, 0x55});
        data.function("next", "_next", 0x3104);
        need_end(data.ask_at(0x3100, 0x3103), d::OriginalEnd::CodeUnread, "Only executable code has an end");
    }
    // A jump through a pointer table outside the function: jmp cs:[eax*4+0x3000].
    refused(d::OriginalEnd::CodeUnread, "A table somewhere else can lead anywhere", [](Ends& e) {
        e.put(0x1000, {0x90, 0x2e, 0xff, 0x24, 0x85});
        e.put_word(0x1005, e.base() + 0x3000);
        e.put(0x1009, {0x8d, 0x40, 0});
    }, 0x1009);
}

TEST_CASE(the_functions_own_jump_tables_have_to_be_known)
{
    diffzilla::test::TempDir scratch;
    {
        // 0x1000 _f: cmp eax,1; ja 0x1014; jmp [eax*4+0x100c]; two slots; 0x1014: xor eax,eax; ret; nop; 0x1018 _g
        Ends inner(scratch.path() / "inner");
        const auto slots = [&](std::uint32_t first, std::uint32_t second) {
            inner.put_word(0x100c, inner.base() + first);
            inner.put_word(0x1010, inner.base() + second);
        };
        inner.put(0x1000, {0x83, 0xf8, 1, 0x77, 0x0f, 0xff, 0x24, 0x85});
        inner.put_word(0x1008, inner.base() + 0x100c);
        slots(0x1014, 0x1016);
        inner.put(0x1014, {0x33, 0xc0, 0xc3, 0x90});
        inner.symbol("g").rva = Rva{0x1018};
        inner.put(0x1018, {0x33, 0xc0, 0xc3, 0x90});
        inner.symbol("h").rva = Rva{0x101c};
        inner.branch(0x101c, 0xe8, 0x1018);
        inner.put(0x1021, {0xc3, 0x8b, 0xc0});
        inner.symbol("k").rva = Rva{0x1024};
        inner.put(0x1024, {0xc3});
        inner.relocations({0x1008, 0x100c, 0x1010});
        need_end(inner.ask(0x1017), d::OriginalEnd::StartInside, "The address of a table between the code reads as another function");
        inner.relocations({0x100c, 0x1010});
        need_end(inner.ask(0x1017), d::OriginalEnd::Proven, "The function's own slots lead into it");
        inner.owned(0x28);
        need_end(inner.ask(0x1017), d::OriginalEnd::Proven, "The same function in a module");
        slots(0x1014, 0x1018);
        need_end(inner.ask(0x1017), d::OriginalEnd::CodeUnread, "A slot that leads to another function makes the table uncertain");
    }
    {
        // The only sign of _g is a slot of the table that _h has.
        Ends slot(scratch.path() / "slot");
        slot.symbol("h").rva = Rva{0x1010}; // cmp eax,1; ja 0x1024; jmp [eax*4+0x101c]; two slots; 0x1024: ret
        slot.put(0x1010, {0x83, 0xf8, 1, 0x77, 0x0f, 0xff, 0x24, 0x85});
        slot.put_word(0x1018, slot.base() + 0x101c);
        slot.put_word(0x101c, slot.base() + 0x1024);
        slot.put_word(0x1020, slot.base() + 0x100c);
        slot.put(0x1024, {0xc3});
        slot.symbol("k").rva = Rva{0x1028};
        slot.owned(0x2c);
        slot.relocations({0x1018, 0x101c, 0x1020});
        need_end(slot.ask(), d::OriginalEnd::NextUnused, "A slot of a jump table is no sign of a function");
    }
    {
        // _f has a recorded lead of 4 bytes that no jump uses.
        Ends lead(scratch.path() / "lead");
        lead.symbol("f").rva = Rva{0x1004};
        lead.symbol("f").lead = 4;
        lead.put(0x1000, {0x90, 0x90, 0x90, 0x90, 0x33, 0xc0, 0x33, 0xc0, 0x33, 0xc0, 0xc3, 0x90});
        need_end(lead.ask_at(0x1000, 0x100b, 0x1004), d::OriginalEnd::OwnTables, "Nothing proves the function's own lead");
        lead.symbol("f").lead = 0;
        need_end(lead.ask_at(0x1004, 0x100b), d::OriginalEnd::Proven, "The same function without it");
    }
}

// The reason says no more than what is known: nothing found, something found in code that isn't followed, or no relocations.
TEST_CASE(an_unproven_next_function_says_what_was_found)
{
    diffzilla::test::TempDir scratch;
    Ends ends(scratch.path());
    ends.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    need_end(ends.ask(), d::OriginalEnd::NoRelocations, "Without relocations, pointers can't be found");
    ends.relocations({0x3084});
    need_end(ends.ask(), d::OriginalEnd::NextUnused, "Nothing refers to the next name");
    ends.branch(0x1100, 0xe8, 0x100c);
    const auto call = ends.ask();
    need_end(call, d::OriginalEnd::NextUnclear, "A call in code without a name proves nothing");
    need(call.rva == 0x1100 && call.next_name == "_g", "The answer should say where the call is");
    ends.function("m", "_m", 0x1100);
    need_end(ends.ask(), d::OriginalEnd::Proven, "The name makes the call certain");
    // _m: mov eax,0xffff07e8; call edx; ret, where 0x1101 reads as a call to 0x100c.
    ends.put(0x1100, {0xb8, 0xe8, 0x06, 0xff, 0xff, 0xff, 0xd2, 0xc3});
    ends.put_word(0x3084, ends.base() + 0x1100);
    need_end(ends.ask(), d::OriginalEnd::NextUnused, "Bytes inside an instruction are no call");
    std::erase_if(ends.project.symbols, [](const ProjectSymbol& s) { return s.id == "m"; });
    ends.put(0x1100, {0xb8, 0, 0, 0, 0, 0xc3});
    ends.put_word(0x1101, ends.base() + 0x100c);
    ends.relocations({0x1101});
    const auto pointer = ends.ask();
    need_end(pointer, d::OriginalEnd::NextUnclear, "A pointer in code without a name can be a slot of a table");
    need(pointer.rva == 0x1101, "The answer should say where the pointer is");
    ends.function("m", "_m", 0x1100);
    need_end(ends.ask(), d::OriginalEnd::NextUnclear, "Nothing shows that _m starts at an instruction");
    ends.branch(0x1120, 0xe8, 0x1100);
    need_end(ends.ask(), d::OriginalEnd::Proven, "An instruction with the address shows that a function starts there");
}

// A Watcom function can run into the next one. Only that one's start shows where the first one ends.
TEST_CASE(a_function_can_run_into_the_next_one)
{
    diffzilla::test::TempDir scratch;
    Ends ends(scratch.path());
    ends.put(0x100a, {0x33, 0xc9}); // xor ecx,ecx
    need_end(ends.ask(0x100c), d::OriginalEnd::Proven, "The called _g starts right where the code of _f runs on");
    need_end(ends.ask(0x100b), d::OriginalEnd::UnnamedBytes, "An end inside an instruction is not proven");
    // The only call to _g is in the code that runs into it, so _g can be a part of _f that calls itself.
    ends.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    ends.branch(0x1000, 0xe8, 0x100c);
    ends.put(0x1005, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    ends.relocations({0x3084});
    need_end(ends.ask(0x100c), d::OriginalEnd::NextUnused, "A function's own call doesn't show that another one starts there");
}

// The original's own code shows functions that the mapping has no name for.
TEST_CASE(a_function_without_a_name_can_come_next)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto fresh = [&] {
        Ends ends(scratch.path() / std::to_string(made++));
        std::erase_if(ends.project.symbols, [](const ProjectSymbol& s) { return s.id == "g"; });
        ends.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90}); // _h doesn't call it.
        return ends;
    };
    const auto next = [](const d::OriginalEndAnswer& answer, const char* message) {
        need_end(answer, d::OriginalEnd::Proven, message);
        need(answer.next_rva == 0x100c && answer.next_name.empty() && answer.fill == 1, "The answer should have the function without a name");
    };
    auto pointer = fresh();
    pointer.relocations({0x3084});
    need_end(pointer.ask(), d::OriginalEnd::UnnamedBytes, "Nothing shows what the bytes are");
    pointer.put_word(0x3084, pointer.base() + 0x100c);
    next(pointer.ask(), "A pointer in data shows that something starts there");
    pointer.branch(0x1020, 0xe9, 0x100c);
    pointer.function("m", "_m", 0x1020);
    pointer.put_word(0x3088, pointer.base() + 0x1020);
    pointer.relocations({0x3084, 0x3088});
    need_end(pointer.ask(), d::OriginalEnd::UnnamedBytes, "A place that a function jumps to can be in the middle of one");
    auto call = fresh();
    call.branch(0x1020, 0xe8, 0x100c);
    call.put(0x1025, {0xc3});
    call.function("m", "_m", 0x1020);
    call.relocations({0x3084});
    need_end(call.ask(), d::OriginalEnd::UnnamedBytes, "Nothing leads to the code with the call");
    call.put_word(0x3084, call.base() + 0x1020);
    next(call.ask(), "A call from code that a pointer leads to shows that a function starts there");
    // A list of functions that the startup code runs: type 0, a priority, an address. The next one jumps to 0x100c, so a
    // pointer alone wouldn't do.
    auto list = fresh();
    list.branch(0x1018, 0xe9, 0x100c);
    for (const auto& [at, entry] : {std::pair{0x3090u, 0x100cu}, {0x3096u, 0x1018u}, {0x309cu, 0x1010u}}) {
        list.put(at, {0, 32});
        list.put_word(at + 2, list.base() + entry);
    }
    list.relocations({0x3092, 0x3098, 0x309e});
    next(list.ask(), "The startup code runs the function");
    list.put(0x3096, {3});
    need_end(list.ask(), d::OriginalEnd::UnnamedBytes, "Records of another type are no such list");
}

TEST_CASE(a_next_function_that_matches_yours_proves_an_end)
{
    diffzilla::test::TempDir scratch;
    Ends ends(scratch.path());
    ends.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    ends.relocations({0x3084});
    need_end(ends.ask(), d::OriginalEnd::NextUnused, "Nothing refers to _g");
    ends.same = {{0x100c, 3}};
    need_end(ends.ask(), d::OriginalEnd::NextUnused, "Three equal bytes can be chance");
    ends.same = {{0x100c, 4}};
    need_end(ends.ask(), d::OriginalEnd::Proven, "With fill in front of it, four equal bytes are enough");
    ends.same = {{0x1010, 16}};
    need_end(ends.ask(), d::OriginalEnd::NextUnused, "Another function that matches says nothing about _g");
    // Without fill in front of it, _g could be the end of _f.
    ends.put(0x100b, {0xc3});
    ends.put(0x100a, {0x90});
    ends.same = {{0x100c, 15}};
    need_end(ends.ask(0x100c), d::OriginalEnd::NextUnused, "A short function can be the same as the end of another one");
    ends.same = {{0x100c, 16}};
    need_end(ends.ask(0x100c), d::OriginalEnd::Proven, "A whole function is not");
    // A jump to a small one behind fill shows that it can be a part of _f that others share.
    Ends shared(scratch.path() / "shared");
    shared.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    shared.branch(0x1018, 0xe9, 0x100c);
    shared.put_word(0x3084, shared.base() + 0x1018);
    shared.relocations({0x3084});
    shared.same = {{0x100c, 4}};
    need_end(shared.ask(), d::OriginalEnd::NextUnused, "Something jumps to the small function");
}

// Code that certainly runs shows which bytes are jumps.
TEST_CASE(false_jumps_and_calls_do_not_stop_the_proof)
{
    diffzilla::test::TempDir scratch;
    {
        // An unnamed function at 0x1100: mov eax,0xfffefee8; call edx; ret. From 0x1101 it reads as a call to 0x1008.
        Ends inner(scratch.path() / "inner");
        inner.put(0x1100, {0xb8});
        inner.branch(0x1101, 0xe8, 0x1008);
        inner.put(0x1105, {0xff, 0xd2, 0xc3});
        inner.relocations({0x3084});
        need_end(inner.ask(), d::OriginalEnd::InsideUnclear, "Nothing shows what the bytes are");
        inner.put_word(0x3084, inner.base() + 0x1120);
        inner.branch(0x1120, 0xe8, 0x1100);
        inner.put(0x1125, {0xc3});
        inner.function("m", "_m", 0x1120);
        need_end(inner.ask(), d::OriginalEnd::Proven, "The original's own code leads to the instruction that they are in");
    }
    {
        // A distance never has a base relocation.
        Ends field(scratch.path() / "field");
        field.branch(0x1100, 0xe8, 0x1008);
        field.relocations({0x3084});
        need_end(field.ask(), d::OriginalEnd::InsideUnclear, "The call can be real");
        field.relocations({0x3084, 0x1101});
        need_end(field.ask(), d::OriginalEnd::Proven, "A relocated address in the call shows that it is none");
    }
    {
        // _f calls a part of itself that it also runs into: 0x1000 call 0x1005; 0x1005: xor eax,eax; ...; 0x100a: ret
        Ends itself(scratch.path() / "itself");
        itself.branch(0x1000, 0xe8, 0x1005);
        itself.put(0x1005, {0x33, 0xc0, 0x33, 0xc0, 0x90, 0xc3, 0x90});
        need_end(itself.ask(), d::OriginalEnd::Proven, "A function can call its own code");
        // The same with a ret in front of the place, so that only the call leads there.
        itself.branch(0x1000, 0xe8, 0x1008);
        itself.put(0x1005, {0xc3, 0x8b, 0xc0, 0x33, 0xc0, 0xc3});
        need_end(itself.ask(), d::OriginalEnd::CodeEndsBefore, "Another function without a name can start behind the ret");
    }
}

// Assembler code: mov eax,0x1008; jmp eax; nop; 0x1008: xor eax,eax; ret
TEST_CASE(a_jump_to_an_address_that_the_function_uses_leads_there)
{
    diffzilla::test::TempDir scratch;
    Ends ends(scratch.path());
    ends.put(0x1000, {0xb8, 0, 0, 0, 0, 0xff, 0xe0, 0x90, 0x33, 0xc0, 0xc3, 0x90});
    ends.put_word(0x1001, ends.base() + 0x1008);
    ends.relocations({0x1001});
    need_end(ends.ask(), d::OriginalEnd::Proven, "The code goes on at the address that the function uses");
    ends.put_word(0x3084, ends.base() + 0x1008);
    ends.relocations({0x1001, 0x3084});
    need_end(ends.ask(), d::OriginalEnd::StartInside, "A pointer in data can still show another function");
    ends.put(0x1005, {0xc3, 0x90});
    ends.relocations({0x1001});
    const auto shorter = ends.ask();
    need_end(shorter, d::OriginalEnd::CodeEndsBefore, "An address alone doesn't lead to code");
    need(shorter.rva == 0x1006, "The answer should say where the code ends");
}

namespace {
// _h calls nothing, so that only what a test adds shows that _g is a function.
Ends lonely(const fs::path& where)
{
    Ends ends(where);
    ends.put(0x1010, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    ends.relocations({0x3084});
    return ends;
}
void without_g(Ends& ends)
{
    std::erase_if(ends.project.symbols, [](const ProjectSymbol& s) { return s.id == "g"; });
}
} // namespace

// A name can be on a part of a function that only its own jump to a computed address leads to.
TEST_CASE(a_computed_jump_needs_a_call_to_the_next_function)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto fresh = [&] {
        auto ends = lonely(scratch.path() / std::to_string(made++));
        ends.put(0x1004, {0xff, 0xe2}); // jmp edx
        return ends;
    };
    auto named = fresh();
    const auto open = named.ask();
    need_end(open, d::OriginalEnd::OwnJump, "The name can be on a part of _f");
    need(open.rva == 0x100c && open.next_name == "_g", "The answer should have the place");
    named.same = {{0x100c, 16}};
    need_end(named.ask(), d::OriginalEnd::OwnJump, "The end of a function can be the same as another one");
    named.put_word(0x3084, named.base() + 0x100c);
    need_end(named.ask(), d::OriginalEnd::OwnJump, "The function can read the address from there");
    named.branch(0x1010, 0xe8, 0x100c);
    named.put(0x1015, {0xc3});
    need_end(named.ask(), d::OriginalEnd::Proven, "A call shows that a function starts there");

    auto unnamed = fresh();
    without_g(unnamed);
    unnamed.put_word(0x3084, unnamed.base() + 0x100c);
    const auto place = unnamed.ask();
    need_end(place, d::OriginalEnd::OwnJump, "A pointer to code without a name is no better");
    need(place.next_rva == 0x100c && place.next_name.empty(), "The answer should have the place without a name");

    auto own_call = fresh();
    own_call.branch(0x1000, 0xe8, 0x100c); // Then je 0x1009; jmp edx; 0x1009: nop; ret
    own_call.put(0x1005, {0x74, 2, 0xff, 0xe2, 0x90, 0xc3, 0x90});
    need_end(own_call.ask(), d::OriginalEnd::OwnJump, "A function can call a part of itself");

    auto list = fresh();
    for (const auto& [at, entry] : {std::pair{0x3090u, 0x100cu}, {0x3096u, 0x1018u}, {0x309cu, 0x1010u}}) {
        list.put(at, {0, 32});
        list.put_word(at + 2, list.base() + entry);
    }
    list.relocations({0x3092, 0x3098, 0x309e});
    need_end(list.ask(), d::OriginalEnd::Proven, "The startup code runs the function");
    // 0x1000 _f: imul eax,eax,6; jmp [eax+list+2]; nop
    for (const std::uint32_t first : {0x3092u, 0x308cu}) {
        list.put(0x1000, {0x6b, 0xc0, 6, 0xff, 0xa0, 0, 0, 0, 0, 0x90, 0x90, 0x90});
        list.put_word(0x1005, list.base() + first);
        list.relocations({0x1005, 0x3092, 0x3098, 0x309e});
        need_end(list.ask(0x1009), d::OriginalEnd::OwnJump, "The list can be a jump table of _f");
        auto nameless = list;
        nameless.saved += 100;
        without_g(nameless);
        need_end(nameless.ask(0x1009), first == 0x3092 ? d::OriginalEnd::UnnamedBytes : d::OriginalEnd::OwnJump, "It shows no function without a name either");
    }
}

// 0x1000 _f: test eax,eax; je _g; xor eax,eax; ret; nop    0x1008 _g: xor ecx,ecx; ret; nop
TEST_CASE(the_functions_own_jump_can_lead_to_its_end_behind_fill)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    ends.put(0x1000, {0x85, 0xc0, 0x74, 4, 0x33, 0xc0, 0xc3, 0x90, 0x33, 0xc9, 0xc3, 0x90});
    ends.symbol("g").rva = Rva{0x1008};
    for (const std::uint32_t size : {4u, 16u}) {
        ends.same = {{0x1008, size}};
        need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "The end of _f can be the same as a function of yours");
    }
    ends.same.clear();
    ends.put_word(0x3084, ends.base() + 0x1008);
    need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "A pointer can lead to a part of a function too");
    ends.branch(0x1010, 0xe8, 0x1008);
    ends.put(0x1015, {0xc3});
    need_end(ends.ask(0x1007), d::OriginalEnd::Proven, "A call shows that a function starts there");

    // It can also run into the place: test eax,eax; je _g; xor eax,eax; _g: xor ecx,ecx; ret
    auto into = lonely(scratch.path() / "into");
    into.put(0x1000, {0x85, 0xc0, 0x74, 2, 0x33, 0xc0, 0x33, 0xc9, 0xc3, 0x90, 0x90, 0x90});
    into.symbol("g").rva = Rva{0x1006};
    into.same = {{0x1006, 16}};
    need_end(into.ask(0x1006), d::OriginalEnd::OwnJump, "_f jumps to _g and also runs into it");
    into.put(0x1002, {0x33, 0xc9});
    need_end(into.ask(0x1006), d::OriginalEnd::Proven, "_f only runs into _g");
}

// 0x1000 _f: xor ecx,ecx; jmp 0x101c    0x1004 _g: a loop's body    0x101c: cmp ecx,10; jl _g; mov eax,ecx; ret
// Nothing in _f leads to _g itself, only to the end of the loop behind it.
TEST_CASE(a_jump_behind_the_next_name_is_a_jump_to_it)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto fresh = [&](std::initializer_list<unsigned> end) {
        auto ends = lonely(scratch.path() / std::to_string(made++));
        for (std::uint32_t at = 0x1004; at < 0x101c; at += 2) ends.put(at, {0x33, 0xc0});
        ends.put(0x101c, {0x83, 0xf9, 10, 0x7c, 0xe3, 0x8b, 0xc1, 0xc3});
        ends.put(0x1000, end);
        ends.symbol("g").rva = Rva{0x1004};
        ends.symbol("h").rva = Rva{0x1040};
        ends.symbol("k").rva = Rva{0x1050};
        ends.put(0x1040, {0xc3});
        ends.put(0x1050, {0xc3});
        return ends;
    };
    for (const std::initializer_list<unsigned> code : {std::initializer_list<unsigned>{0x33, 0xc9, 0xeb, 0x18}, {0x74, 0x1a, 0xeb, 0x18}}) {
        auto same = fresh(code);
        same.same = {{0x1004, 24}};
        need_end(same.ask(0x1004), d::OriginalEnd::OwnJump, "A loop's body can be the same as a function of yours");
        auto pointed = fresh(code);
        pointed.put_word(0x3084, pointed.base() + 0x1004);
        need_end(pointed.ask(0x1004), d::OriginalEnd::OwnJump, "A pointer can lead to a part of a function");
        pointed.branch(0x1040, 0xe8, 0x1004);
        pointed.put(0x1045, {0xc3});
        need_end(pointed.ask(0x1004), d::OriginalEnd::Proven, "A call from another function shows that _g is one");
    }
    // The next name behind _g can also be in the function, so a place that isn't a function start says no more.
    auto shared = fresh({0x33, 0xc9, 0xeb, 0x3a}); // To 0x103e, in _h.
    shared.put(0x101c, {0x8b, 0xc1, 0xc3});
    shared.same = {{0x1004, 24}};
    shared.put(0x103c, {0x33, 0xc0, 0x33, 0xc0});
    shared.put(0x103e, {0x8b, 0xc1, 0xc3});
    shared.symbol("h").rva = Rva{0x103c};
    need_end(shared.ask(0x1004), d::OriginalEnd::OwnJump, "The end of _h can be a part of _f, with _g and _h in it");
    shared.symbol("h").rva = Rva{0x103e};
    need_end(shared.ask(0x1004), d::OriginalEnd::Proven, "_f jumps to the start of _h, which is another function");
    shared.symbol("h").rva = Rva{0x103c};
    shared.branch(0x1050, 0xe8, 0x1004);
    shared.put(0x1055, {0xc3});
    need_end(shared.ask(0x1004), d::OriginalEnd::Proven, "A call from another function shows that _g is one");
}

// 0x1000 _f: jmp 0x1010; 0x1004 _g: a loop's body; 0x1008 _h: in it too; 0x1010: cmp ecx,10; jl _g; mov eax,ecx; ret
TEST_CASE(two_names_inside_a_function_are_no_end)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    ends.put(0x1000, {0x33, 0xc9, 0xeb, 0x0c});
    for (std::uint32_t at = 0x1004; at < 0x1010; at += 2) ends.put(at, {0x33, 0xc0});
    ends.put(0x1010, {0x83, 0xf9, 10, 0x7c, 0xef, 0x8b, 0xc1, 0xc3});
    ends.symbol("g").rva = Rva{0x1004};
    ends.symbol("h").rva = Rva{0x1008};
    ends.symbol("k").rva = Rva{0x1050};
    ends.put(0x1050, {0xc3});
    ends.same = {{0x1004, 24}};
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "The function goes on behind two names, so a match of the first says nothing");
    ends.same.clear();
    ends.put_word(0x3084, ends.base() + 0x1004);
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "A pointer to the first name says nothing either");
}

// 0x1000 _f: test eax,eax; je 0x1010; mov eax,ecx; ret; nop    0x1008 _g: mov eax,edx; ret; nops    0x1010: xor eax,eax; ret
TEST_CASE(code_behind_the_next_function_that_only_the_function_reaches_is_its_own)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    ends.put(0x1000, {0x85, 0xc0, 0x74, 0x0c, 0x8b, 0xc1, 0xc3, 0x90, 0x8b, 0xc2, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x33, 0xc0, 0xc3, 0x90});
    ends.symbol("g").rva = Rva{0x1008};
    ends.symbol("h").rva = Rva{0x1040};
    ends.symbol("k").rva = Rva{0x1050};
    ends.put(0x1040, {0xc3});
    ends.put(0x1045, {0xc3});
    ends.put(0x1050, {0xc3});
    ends.branch(0x1040, 0xe8, 0x1008);
    need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "_f goes on behind _g, also when something calls _g");
    // Both functions can have one end.
    ends.put(0x1008, {0x85, 0xd2, 0x74, 4});
    ends.put(0x100c, {0x8b, 0xc2, 0xc3, 0x90});
    need_end(ends.ask(0x1007), d::OriginalEnd::Proven, "_g reaches the end that it shares with _f");
    ends.put(0x1008, {0x74, 7, 0x8b, 0xc2, 0xc3, 0x90, 0x90, 0x90});
    need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "_g goes over that place in an instruction that starts elsewhere");
    // 0x1010 can also be in a function without a name, which starts at 0x100e.
    ends.put(0x1008, {0x8b, 0xc2, 0xc3, 0x90, 0x90, 0x90, 0x33, 0xc9});
    need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "Nothing shows that a function starts at 0x100e");
    ends.branch(0x1050, 0xe8, 0x100e);
    ends.put(0x1055, {0xc3});
    ends.put_word(0x3084, ends.base() + 0x1050); // The original leads to _k.
    need_end(ends.ask(0x1007), d::OriginalEnd::Proven, "The function at 0x100e, which _k calls, shares its end with _f");
}

// 0x1000 _f: jmp 0x1042, behind the name _h, where a call leads back to _g. All of it can be one function.
TEST_CASE(a_call_from_a_name_that_the_function_jumps_into_can_be_its_own)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    ends.put(0x1000, {0x33, 0xc9, 0xeb, 0x3e, 0x33, 0xc0, 0xc3, 0x90});
    ends.symbol("g").rva = Rva{0x1004};
    ends.symbol("h").rva = Rva{0x1010};
    ends.symbol("k").rva = Rva{0x1050};
    ends.put(0x1010, {0xc3});
    ends.put(0x1050, {0xc3});
    ends.branch(0x1042, 0xe8, 0x1004);
    ends.put(0x1047, {0xc3});
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "The call is in the function's own code");
    // _h calls _g and returns in front of the place that _f jumps to, so only _f gets there.
    ends.branch(0x1010, 0xe8, 0x1004);
    ends.put(0x1015, {0xc3});
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "_f goes on behind _h, also when something calls _g");
    ends.branch(0x1050, 0xe8, 0x1004);
    ends.put(0x1055, {0xc3});
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "A call from _k shows that _g is a function, but not that _f ends in front of it");
    // Now _h goes on to that place, so the two can share it.
    ends.branch(0x1015, 0xe9, 0x1042);
    need_end(ends.ask(0x1004), d::OriginalEnd::Proven, "_h reaches the end that it shares with _f, and _k calls _g");
    ends.put(0x1050, {0xc3, 0x90, 0x90, 0x90, 0x90});
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "All of _h can be a part of _f too, so its call says nothing");
}

// _f jumps into _g, and _g calls itself hundreds of times. None of these calls counts, so none needs the code around it.
TEST_CASE(many_calls_of_the_next_function_to_itself_show_nothing)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    // The code gets 0x1000 bytes, at the end of the file.
    const auto text = testing::SyntheticPe::section_table;
    const auto old = parse_pe(ends.bytes).read(Rva{0x1000}, 0x60);
    const std::vector<std::byte> code(old.begin(), old.end());
    const auto place = (ends.bytes.size() + 0x1ff) / 0x200 * 0x200;
    ends.bytes.resize(place + 0x1000);
    testing::put32(ends.bytes, text + 8, 0x1000);
    testing::put32(ends.bytes, text + 16, 0x1000);
    testing::put32(ends.bytes, text + 20, static_cast<std::uint32_t>(place));
    std::ranges::copy(code, ends.bytes.begin() + static_cast<std::ptrdiff_t>(place));
    ends.put(0x1000, {0x33, 0xc9, 0xeb, 0x02, 0x33, 0xc0});
    std::uint32_t at = 0x1006;
    for (; at < 0x1e00; at += 5) ends.branch(at, 0xe8, 0x1004);
    ends.put(at, {0xc3});
    ends.symbol("g").rva = Rva{0x1004};
    ends.symbol("h").rva = Rva{0x1f00};
    ends.symbol("k").rva = Rva{0x1f10};
    ends.put(0x1f00, {0xc3});
    ends.put(0x1f10, {0xc3});
    need_end(ends.ask(0x1004), d::OriginalEnd::OwnJump, "A call of _g to itself shows nothing");
}

// 0x1000: two slots; 0x1008 _f: cmp eax,1; ja 0x1015; jmp cs:[eax*4+0x1000]; 0x1015: ret; nop; nop    0x1018 _g: xor eax,eax; ret
TEST_CASE(a_slot_of_the_functions_own_table_can_lead_to_the_next_name)
{
    diffzilla::test::TempDir scratch;
    for (const std::uint32_t slot : {0x1015u, 0x1018u}) {
        auto ends = lonely(scratch.path() / std::to_string(slot));
        ends.put_word(0x1000, ends.base() + 0x1015);
        ends.put_word(0x1004, ends.base() + slot);
        ends.put(0x1008, {0x83, 0xf8, 1, 0x77, 8, 0x2e, 0xff, 0x24, 0x85});
        ends.put_word(0x1011, ends.base() + 0x1000);
        ends.put(0x1015, {0xc3, 0x8b, 0xc0, 0x33, 0xc0, 0xc3, 0x90});
        ends.put_word(0x3084, ends.base() + 0x1008);
        ends.symbol("f").rva = Rva{0x1008};
        ends.symbol("f").lead = 8;
        ends.symbol("g").rva = Rva{0x1018};
        ends.symbol("h").rva = Rva{0x101c};
        ends.put(0x101c, {0xc3});
        ends.symbol("k").rva = Rva{0x1024};
        ends.put(0x1024, {0xc3});
        ends.relocations({0x1000, 0x1004, 0x1011, 0x3084});
        ends.same = {{0x1018, 16}};
        need_end(ends.ask_at(0x1000, 0x1016, 0x1008), slot == 0x1015 ? d::OriginalEnd::Proven : d::OriginalEnd::OwnJump, "A slot of the function's own table leads there");
    }
}

// If _f jumps or runs to the next name, a call from there can come from the same function.
TEST_CASE(a_call_from_the_next_name_itself_can_be_the_functions_own)
{
    diffzilla::test::TempDir scratch;
    // 0x1000 _f: mov edx,_g; jmp edx; nop    0x1008 _g: dec eax; je 0x1010; call _g; 0x1010: ret
    auto ends = lonely(scratch.path());
    ends.put(0x1000, {0xba, 0, 0, 0, 0, 0xff, 0xe2, 0x90, 0x48, 0x74, 5});
    ends.put_word(0x1001, ends.base() + 0x1008);
    ends.branch(0x100b, 0xe8, 0x1008);
    ends.put(0x1010, {0xc3});
    ends.symbol("g").rva = Rva{0x1008};
    ends.symbol("h").rva = Rva{0x1014};
    ends.put(0x1014, {0xc3});
    ends.relocations({0x1001});
    need_end(ends.ask(0x1007), d::OriginalEnd::OwnJump, "The function can call itself at its second part");
    ends.put(0x1000, {0x33, 0xc0, 0x33, 0xc0, 0xeb, 2, 0x90, 0x90}); // jmp _g
    ends.relocations({0x3084});
    need_end(ends.ask(0x1006), d::OriginalEnd::OwnJump, "The same with a jump that shows its target");
    ends.put(0x1004, {0x33, 0xc0, 0x33, 0xc0});
    need_end(ends.ask(0x1008), d::OriginalEnd::NextUnused, "The same if _f runs into it");
    ends.branch(0x1018, 0xe8, 0x1008);
    ends.put(0x101d, {0xc3});
    ends.put_word(0x3084, ends.base() + 0x1018);
    need_end(ends.ask(0x1008), d::OriginalEnd::Proven, "A call from another function");
    // Without a jump to it, _g is a function that calls itself.
    ends.put(0x1000, {0x33, 0xc0, 0x33, 0xc0, 0xc3, 0x90, 0x90, 0x90});
    ends.put(0x1018, {0xc3});
    ends.relocations({0x3084, 0x3088});
    ends.put_word(0x3084, ends.base() + 0x1018);
    ends.put_word(0x3088, ends.base() + 0x1008);
    need_end(ends.ask(0x1005), d::OriginalEnd::Proven, "A pointer in data shows a function that _f doesn't lead to");
}

// A function can use the address of a part of itself, and what it does with it can be out of sight.
TEST_CASE(the_functions_own_pointer_does_not_prove_the_next_function)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto own = [&](std::initializer_list<unsigned> code, std::uint32_t field, d::OriginalEnd expected, const char* message) {
        auto ends = lonely(scratch.path() / std::to_string(made++));
        for (std::uint32_t at = 0x1000; at < 0x100c; ++at) ends.put(at, {0x90});
        ends.put(0x100b - static_cast<std::uint32_t>(code.size()), code);
        ends.put_word(field, ends.base() + 0x100c);
        ends.relocations({field});
        need_end(ends.ask(), expected, message);
        ends.put(0x1010, {0x68}); // push _g; pop eax; ret
        ends.put_word(0x1011, ends.base() + 0x100c);
        ends.put(0x1015, {0x58, 0xc3});
        ends.put_word(0x3084, ends.base() + 0x1010);
        ends.relocations({field, 0x1011, 0x3084});
        if (expected != d::OriginalEnd::OwnJump) need_end(ends.ask(), d::OriginalEnd::Proven, "Another function has the address too");
    };
    own({0xba, 0, 0, 0, 0, 0xe9, 0x0d, 0, 0, 0}, 0x1002, d::OriginalEnd::NextUnused, "mov edx,_g; jmp _k, which can jump there");
    own({0xc7, 0x45, 0, 0, 0, 0, 0, 0xc3}, 0x1006, d::OriginalEnd::NextUnused, "mov [ebp],_g; ret");
    own({0x68, 0, 0, 0, 0, 0xc3}, 0x1006, d::OriginalEnd::OwnJump, "push _g; ret");
}

// push and ret jump to what was pushed.
TEST_CASE(a_return_to_a_pushed_address_is_a_computed_jump)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto returns = [&](std::initializer_list<unsigned> code, d::OriginalEnd expected, const char* message, std::vector<std::uint32_t> fields = {}) {
        auto ends = lonely(scratch.path() / std::to_string(made++));
        for (std::uint32_t at = 0x1000; at < 0x100c; ++at) ends.put(at, {0x90});
        ends.put(0x100b - static_cast<std::uint32_t>(code.size()), code);
        for (const auto field : fields) ends.put_word(field, ends.base() + 0x3010);
        fields.push_back(0x3084);
        ends.relocations(fields);
        ends.same = {{0x100c, 16}};
        need_end(ends.ask(), expected, message);
    };
    returns({0x52, 0xc3}, d::OriginalEnd::OwnJump, "push edx; ret");
    returns({0xff, 0x32, 0xc2, 4, 0}, d::OriginalEnd::OwnJump, "push [edx]; ret 4");
    returns({0x68, 0, 0, 0, 0, 0xc3}, d::OriginalEnd::OwnJump, "push of an address; ret", {0x1006});
    returns({0x68, 0, 0x10, 0x40, 0, 0xc3}, d::OriginalEnd::Proven, "push of a number; ret");
    returns({0x52, 0x74, 2, 0x5a, 0x90, 0xc3}, d::OriginalEnd::OwnJump, "push edx; je to the ret");
    returns({0x52, 0x5a, 0xc3}, d::OriginalEnd::Proven, "push edx; pop edx; ret");
    returns({0x74, 3, 0x52, 0xeb, 1, 0x90, 0xc3}, d::OriginalEnd::OwnJump, "push edx; jmp to the ret");
}

TEST_CASE(a_jump_from_code_that_nothing_reaches_counts_against_a_short_match)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto fresh = [&] { return lonely(scratch.path() / std::to_string(made++)); };
    const auto short_match = [&](d::OriginalEnd expected, const char* message, auto change) {
        auto ends = fresh();
        ends.same = {{0x100c, 4}};
        change(ends);
        need_end(ends.ask(), expected, message);
    };
    short_match(d::OriginalEnd::Proven, "Nothing jumps there", [](Ends&) {});
    short_match(d::OriginalEnd::NextUnused, "_k jumps there", [](Ends& e) { e.branch(0x1018, 0xe9, 0x100c); });
    short_match(d::OriginalEnd::NextUnused, "_k jumps there with an 8-bit distance", [](Ends& e) { e.put(0x1018, {0xeb, 0xf2}); });
    // jmp has two bytes and reaches 128 back from behind them, and 127 forward.
    short_match(d::OriginalEnd::NextUnused, "The farthest 8-bit jump back", [](Ends& e) { e.put(0x108a, {0xeb, 0x80}); });
    short_match(d::OriginalEnd::Proven, "The same bytes one behind it", [](Ends& e) { e.put(0x108b, {0xeb, 0x80}); });
    for (const std::uint32_t source : {0x110au, 0x110bu}) {
        auto ends = fresh();
        ends.put(0x1180, {0x85, 0xc0, 0x74, 4, 0x33, 0xc0, 0xeb, 2, 0x8b, 0xc1, 0xc3, 0x90, 0x33, 0xc0, 0xc3, 0x90});
        ends.put(source, {0xeb, 0x7f});
        for (const auto& [id, rva] : {std::pair{"h", 0x1010u}, {"f", 0x1180u}, {"g", 0x118cu}, {"k", 0x1190u}}) ends.symbol(id).rva = Rva{rva};
        ends.put(0x1190, {0xc3});
        ends.same = {{0x118c, 4}};
        need_end(ends.ask_at(0x1180, 0x118b), source == 0x110b ? d::OriginalEnd::NextUnused : d::OriginalEnd::Proven, "The farthest 8-bit jump forward");
    }
    short_match(d::OriginalEnd::NextUnused, "A conditional jump far away", [](Ends& e) {
        e.put(0x1100, {0x0f, 0x84});
        e.put_word(0x1102, 0x100cu - 0x1106u);
    });
    short_match(d::OriginalEnd::Proven, "A relocated address in the jump shows that it is none", [](Ends& e) {
        e.branch(0x1100, 0xe9, 0x100c);
        e.relocations({0x3084, 0x1101});
    });
    // 0x1100: two slots; 0x1108 _m: cmp eax,1; ja 0x1115; jmp cs:[eax*4+0x1100]; 0x1115: ret
    for (const bool there : {false, true})
        short_match(there ? d::OriginalEnd::NextUnused : d::OriginalEnd::Proven, "A slot of a jump table leads there", [&](Ends& e) {
            e.put_word(0x1100, e.base() + 0x1115);
            e.put_word(0x1104, e.base() + (there ? 0x100c : 0x1115));
            e.put(0x1108, {0x83, 0xf8, 1, 0x77, 8, 0x2e, 0xff, 0x24, 0x85});
            e.put_word(0x1111, e.base() + 0x1100);
            e.put(0x1115, {0xc3});
            e.function("m", "_m", 0x1108);
            e.put_word(0x3084, e.base() + 0x1108);
            e.relocations({0x1100, 0x1104, 0x1111, 0x3084});
        });
    // The same for a place without a name that a pointer leads to.
    const auto unnamed = [&](d::OriginalEnd expected, const char* message, auto change) {
        auto ends = fresh();
        without_g(ends);
        ends.put_word(0x3084, ends.base() + 0x100c);
        change(ends);
        need_end(ends.ask(), expected, message);
    };
    unnamed(d::OriginalEnd::Proven, "Nothing jumps there", [](Ends&) {});
    unnamed(d::OriginalEnd::UnnamedBytes, "_k jumps there", [](Ends& e) { e.branch(0x1018, 0xe9, 0x100c); });
    unnamed(d::OriginalEnd::UnnamedBytes, "Code without a name jumps there", [](Ends& e) { e.put(0x1014, {0xeb, 0xf6}); });
    // The bytes in sub ebx,-3 look like jmp 0x100c.
    unnamed(d::OriginalEnd::Proven, "The bytes of its own instruction look like a jump", [](Ends& e) { e.put(0x100c, {0x83, 0xeb, 0xfd, 0xc3}); });
    unnamed(d::OriginalEnd::UnnamedBytes, "It jumps to its own start", [](Ends& e) { e.put(0x100c, {0x74, 0xfe, 0xc3}); });
}

// Data can be between the code of functions, and pointers lead to it too.
TEST_CASE(data_that_a_pointer_leads_to_is_no_next_function)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto pointed = [&](d::OriginalEnd expected, const char* message, auto change) {
        auto ends = lonely(scratch.path() / std::to_string(made++));
        without_g(ends);
        ends.symbol("h").rva = Rva{0x1030};
        ends.symbol("k").rva = Rva{0x1040};
        ends.put(0x100c, {0x33, 0xc0, 0x8b, 0xc8, 0xc3, 0x8d, 0x40, 0});
        for (std::uint32_t at = 0x1014; at < 0x1030; at += 4) ends.put(at, {0x33, 0xc0, 0xc3, 0x90});
        ends.put(0x1030, {0xc3});
        ends.put(0x1040, {0xc3});
        ends.put_word(0x3084, ends.base() + 0x100c);
        change(ends);
        const auto answer = ends.ask();
        need_end(answer, expected, message);
        if (expected == d::OriginalEnd::UnnamedBytes) need(answer.rva >= 0x100c && answer.next_name == "_h", "The answer should say where the bytes are");
    };
    const auto refused = [&](const char* message, auto change) { pointed(d::OriginalEnd::UnnamedBytes, message, change); };
    pointed(d::OriginalEnd::Proven, "A function", [](Ends&) {});
    refused("A text in front of code", [](Ends& e) { e.put(0x100c, {'P', 'Q', 'R', 'S', 0}); });
    refused("Digits without an end", [](Ends& e) { e.put(0x100c, {'P', 'Q', 'R', 'S', 'P', 'Q', 'R', 'S'}); });
    refused("Numbers with zeros", [](Ends& e) { e.put(0x100c, {0x33, 0xc0, 0, 0}); });
    refused("Bytes that are no instruction", [](Ends& e) { e.put(0x100c, {0x33, 0xc0, 0xff, 0xff}); });
    refused("Bytes that read as code up to the next name", [](Ends& e) {
        for (std::uint32_t at = 0x100c; at < 0x1030; at += 2) e.put(at, {0x33, 0xc0});
    });
    refused("An address", [](Ends& e) {
        e.put_word(0x100c, e.base() + 0x3000);
        e.put(0x100c, {0xa8}); // Reads as test al,imm8.
        e.relocations({0x3084, 0x100c});
    });
    refused("An address that starts inside an instruction and ends behind it", [](Ends& e) {
        e.put(0x100c, {0xb0});
        e.put_word(0x100d, e.base() + 0x3000);
        e.put(0x1011, {0xc3});
        e.relocations({0x3084, 0x100d});
    });
    // 0x100c: cmp eax,1; ja 0x1020; jmp [eax*4+0x1018]; two slots; 0x1020: ret
    for (const std::uint32_t slot : {0x1020u, 0x1030u})
        pointed(slot == 0x1020 ? d::OriginalEnd::Proven : d::OriginalEnd::UnnamedBytes, "A jump table that leads to another function", [&](Ends& e) {
            e.put(0x100c, {0x83, 0xf8, 1, 0x77, 0x0f, 0xff, 0x24, 0x85});
            e.put_word(0x1014, e.base() + 0x1018);
            e.put_word(0x1018, e.base() + 0x1020);
            e.put_word(0x101c, e.base() + slot);
            e.put(0x1020, {0xc3});
            e.relocations({0x3084, 0x1014, 0x1018, 0x101c});
        });
    // mov al,[eax+0x100c] in a function that something points to.
    for (const std::uint32_t read : {0x100cu, 0x100eu})
        refused("An instruction reads the place", [&](Ends& e) {
            e.put(0x1100, {0x8a, 0x80});
            e.put_word(0x1102, e.base() + read);
            e.put(0x1106, {0xc3});
            e.function("m", "_m", 0x1100);
            e.put_word(0x3088, e.base() + 0x1100);
            e.relocations({0x3084, 0x3088, 0x1102});
        });
    pointed(d::OriginalEnd::Proven, "An instruction uses the address", [](Ends& e) {
        e.put(0x1100, {0x8d, 0x80}); // lea eax,[eax+0x100c]
        e.put_word(0x1102, e.base() + 0x100c);
        e.put(0x1106, {0xc3});
        e.function("m", "_m", 0x1100);
        e.put_word(0x3088, e.base() + 0x1100);
        e.relocations({0x3084, 0x3088, 0x1102});
    });
}

// A name can be on data between the code too.
TEST_CASE(an_instruction_that_reads_a_place_shows_no_function_there)
{
    diffzilla::test::TempDir scratch;
    for (const bool reads : {false, true}) {
        auto ends = lonely(scratch.path() / (reads ? "reads" : "takes"));
        ends.put(0x1100, {reads ? 0x8au : 0x8du, 0x80}); // mov al,[eax+0x100c] or lea eax,[eax+0x100c]
        ends.put_word(0x1102, ends.base() + 0x100c);
        ends.put(0x1106, {0xc3});
        ends.function("m", "_m", 0x1100);
        ends.put_word(0x3084, ends.base() + 0x1100);
        ends.relocations({0x1102, 0x3084});
        const auto answer = ends.ask();
        need((answer.end == d::OriginalEnd::Proven) != reads, "The instruction says otherwise: " + std::string(d::original_end_reason(answer.end)));
    }
}

TEST_CASE(unnamed_bytes_start_behind_the_tables_in_front_of_them)
{
    diffzilla::test::TempDir scratch;
    auto ends = lonely(scratch.path());
    without_g(ends);
    ends.symbol("h").rva = Rva{0x1018};
    ends.symbol("k").rva = Rva{0x1020};
    ends.put_word(0x100c, ends.base() + 0x1012);
    ends.put(0x1010, {0x33, 0xc0, 0xc3, 0x90});
    ends.relocations({0x3084, 0x100c});
    const auto answer = ends.ask();
    need_end(answer, d::OriginalEnd::UnnamedBytes, "Nothing leads to the code behind the table");
    need(answer.rva == 0x1010, "A function starts behind its table, not at it");
}

TEST_CASE(the_functions_own_references_show_no_next_function_without_a_name)
{
    diffzilla::test::TempDir scratch;
    auto call = lonely(scratch.path() / "call");
    without_g(call);
    call.branch(0x1000, 0xe8, 0x100c);
    call.put(0x1005, {0x33, 0xc0, 0x33, 0xc0, 0x90, 0xc3, 0x90});
    call.put_word(0x3084, call.base() + 0x1000);
    need_end(call.ask(), d::OriginalEnd::UnnamedBytes, "The function's own call can lead to a part of itself");
    auto pointer = lonely(scratch.path() / "pointer");
    without_g(pointer);
    pointer.put(0x1000, {0xb8}); // mov eax,0x100c
    pointer.put_word(0x1001, pointer.base() + 0x100c);
    pointer.put(0x1005, {0x33, 0xc0, 0x33, 0xc0, 0x90, 0xc3, 0x90});
    pointer.put_word(0x3084, pointer.base() + 0x1000);
    pointer.relocations({0x1001, 0x3084});
    need_end(pointer.ask(), d::OriginalEnd::UnnamedBytes, "The function's own pointer can lead to a part of itself");
}

TEST_CASE(fill_that_only_the_linker_or_an_assembler_makes)
{
    diffzilla::test::TempDir scratch;
    {
        // One zero in front of an even address, where another module can start.
        Ends zero(scratch.path() / "zero");
        zero.put(0x100b, {0});
        const auto answer = zero.ask();
        need_end(answer, d::OriginalEnd::Proven, "The linker's zero is fill");
        need(answer.fill == 1, "The zero is the fill");
        zero.owned(0x20);
        need_end(zero.ask(), d::OriginalEnd::UnnamedBytes, "Inside one module it is data of the code");
        const auto text = zero.project.contributions.front().section_id;
        zero.project.modules.push_back({"next", "Next", "b.obj", "modules/next.toml"});
        zero.project.contributions = {{"code", "unit", text, Rva{0x1000}, 0xb, SectionKind::Code, 1}, {"more", "next", text, Rva{0x100c}, 0x14, SectionKind::Code, 1}};
        need_end(zero.ask(), d::OriginalEnd::Proven, "Between two modules it is fill");
        zero.project.modules.clear();
        zero.project.contributions.clear();
        zero.put(0x1009, {0xc3, 0});
        zero.symbol("g").rva = Rva{0x100b};
        zero.put(0x1006, {0x8b, 0xc1, 0x90, 0xc3, 0});
        zero.put(0x1003, {3});
        zero.branch(0x1010, 0xe8, 0x100b);
        need_end(zero.ask(0x100a), d::OriginalEnd::UnnamedBytes, "No linker puts a zero in front of an odd address");
    }
    {
        Ends aligned(scratch.path() / "aligned");
        aligned.put(0x100b, {0x87, 0xdb, 0x87, 0xdb, 0x90});
        aligned.symbol("g").rva = Rva{0x1010};
        aligned.symbol("h").rva = Rva{0x1018};
        aligned.symbol("k").rva = Rva{0x1020};
        aligned.put(0x1010, {0x33, 0xc0, 0xc3, 0x90, 0x8d, 0x40, 0, 0x90});
        aligned.branch(0x1018, 0xe8, 0x1010);
        aligned.put(0x101d, {0xc3, 0x8b, 0xc0, 0xc3});
        need_end(aligned.ask(0x1010), d::OriginalEnd::Proven, "The assembler's fill is a part of the function in front of it");
        aligned.put(0x100d, {0x87, 0xd2});
        need_end(aligned.ask(0x1010), d::OriginalEnd::CodeEndsBefore, "Other bytes are no fill");
        // A nop alone: only the length without it is right.
        aligned.put(0x100a, {0x90, 0x90, 0x90, 0x90, 0xc3, 0x90});
        need_end(aligned.ask(0x1010), d::OriginalEnd::CodeEndsBefore, "A nop is a compiler's fill, which is no part of a function");
        need_end(aligned.ask(0x100f), d::OriginalEnd::Proven, "The function ends in front of the nop");
    }
}

TEST_CASE(jumps_from_shared_code_and_tables_around_an_end)
{
    diffzilla::test::TempDir scratch;
    {
        // The tables of _m, in front of it, lead into _f. 0x1100: two slots; 0x1108 _m: cmp eax,1; ja 0x1115;
        // jmp cs:[eax*4+0x1100]; 0x1115: ret
        Ends slots(scratch.path() / "slots");
        slots.put_word(0x1100, slots.base() + 0x1115);
        slots.put_word(0x1104, slots.base() + 0x1008);
        slots.put(0x1108, {0x83, 0xf8, 1, 0x77, 8, 0x2e, 0xff, 0x24, 0x85});
        slots.put_word(0x1111, slots.base() + 0x1100);
        slots.put(0x1115, {0xc3});
        slots.function("m", "_m", 0x1108);
        slots.branch(0x1130, 0xe8, 0x1108);
        slots.put(0x1135, {0xc3});
        slots.function("n", "_n", 0x1130);
        slots.put_word(0x3084, slots.base() + 0x1130);
        slots.relocations({0x1100, 0x1104, 0x1111, 0x3084});
        need_end(slots.ask(), d::OriginalEnd::Proven, "A slot of another function's table starts no function");
    }
    {
        // _h calls 0x1040, which has no name and jumps to the fill with an 8-bit distance.
        Ends jump(scratch.path() / "jump");
        jump.symbol("k").rva = Rva{0x1180};
        jump.put(0x1180, {0xc3});
        jump.branch(0x1010, 0xe8, 0x1040);
        jump.put(0x1015, {0xc3});
        jump.put(0x1040, {0x33, 0xc0, 0xc3});
        jump.put_word(0x3084, jump.base() + 0x1010);
        jump.put_word(0x3088, jump.base() + 0x100c);
        jump.relocations({0x3084, 0x3088});
        need_end(jump.ask(), d::OriginalEnd::Proven, "Nothing jumps there");
        jump.put(0x1040, {0xeb, 0xc9}); // To 0x100b.
        need_end(jump.ask(), d::OriginalEnd::FillUsed, "Code without a name jumps to the fill");
    }
}

// What the original's own code shows without any name.
TEST_CASE(reached_code_has_only_certain_instructions)
{
    diffzilla::test::TempDir scratch;
    unsigned made = 0;
    const auto reached = [&](Ends& ends, std::vector<std::uint32_t> roots, std::vector<std::uint32_t> fields = {}) {
        ends.finish();
        const auto image = load_pe(ends.save(std::to_string(made++)) / "original.exe");
        detail::TableLeads tables;
        tables.fields = std::move(fields);
        return detail::ReachedCode(image, tables, roots);
    };
    Ends ends(scratch.path() / "ends");
    // mov eax,0xffff..e8; ret. From its second byte it is a call to 0x1180.
    ends.put(0x1100, {0xb8, 0xe8, 0xfa, 0, 0, 0, 0xc3});
    ends.branch(0x1101, 0xe8, 0x1180);
    ends.put(0x1106, {0xc3});
    ends.put(0x1180, {0xc3});
    for (const auto& roots : {std::vector<std::uint32_t>{0x1100, 0x1101}, {0x1101, 0x1100}}) {
        const auto both = reached(ends, roots);
        for (std::uint32_t at = 0x1100; at < 0x1105; ++at) need(!both.instruction_at(at), "Two readings of the same bytes, so neither is certain");
    }
    need(reached(ends, {0x1100, 0x1101}).calls().size() == 1, "The first reading has the call");
    need(reached(ends, {0x1101, 0x1100}).calls().empty(), "The second reading is not followed");
    // A base relocation is in an address or a number of an instruction, and nowhere else.
    need(!reached(ends, {0x1101}, {0x1102}).instruction_at(0x1101), "A distance has no base relocation");
    need(reached(ends, {0x1101}, {0x1102}).calls().empty(), "So this is no call");
    need(reached(ends, {0x1100}, {0x1101}).instruction_at(0x1100).has_value(), "A number can have one");
    // xor eax,eax; call 0x1180; xor ecx,ecx; no instruction
    ends.put(0x1100, {0x33, 0xc0});
    ends.branch(0x1102, 0xe8, 0x1180);
    ends.put(0x1107, {0x33, 0xc9, 0xff, 0xff});
    const auto cut = reached(ends, {0x1100});
    need(cut.instruction_at(0x1100) && cut.instruction_at(0x1102) && cut.calls().size() == 1, "The code up to the call is certain");
    need(!cut.instruction_at(0x1107), "The call doesn't come back, or this is no code");
    ends.put(0x1102, {0x33, 0xc0, 0x33, 0xc0, 0x90});
    need(!reached(ends, {0x1100}).instruction_at(0x1100), "Without a call, nothing is certain");
    // jmp cs:[eax*4+0x1120], with two slots
    ends.put(0x1100, {0x2e, 0xff, 0x24, 0x85});
    ends.put_word(0x1104, ends.base() + 0x1120);
    ends.put_word(0x1120, ends.base() + 0x1180);
    ends.put_word(0x1124, ends.base() + 0x1184);
    ends.put(0x1184, {0xc3});
    const auto table = reached(ends, {0x1100}, {0x1104, 0x1120, 0x1124});
    need(table.jumps().size() == 2 && table.jumps()[1].target == 0x1184 && table.instruction_at(0x1184), "The slots lead to code");
    need(reached(ends, {0x1100}, {0x1104, 0x1120}).jumps().size() == 1, "A table ends at the first slot without a relocation");
}

// An image comparison itself finds which functions the original has unchanged.
TEST_CASE(the_next_function_in_your_object_proves_an_end)
{
    diffzilla::test::TempDir scratch;
    const std::initializer_list<unsigned> f{0x85, 0xc0, 0x74, 4, 0x33, 0xc0, 0xeb, 2, 0x8b, 0xc1, 0xc3, 0x90};
    enum class Change { None, Byte, Short, Data };
    for (const auto change : {Change::None, Change::Byte, Change::Short, Change::Data}) {
        auto original = lonely(scratch.path() / std::to_string(static_cast<int>(change)));
        original.symbol("h").rva = Rva{0x1014};
        original.put(0x100c, {0x33, 0xc0, 0x33, 0xc9, 0xc3, 0x8d, 0x40, 0});
        original.put(0x1014, {0xc3});
        if (change == Change::Data) original.symbol("g").kind = SymbolKind::Data;
        std::vector<unsigned> both(f);
        both.insert(both.end(), {0x33, change == Change::Byte ? 0xd2u : 0xc0u, 0x33, 0xc9, 0xc3});
        if (change == Change::Short) {
            original.put(0x100c, {0x33, 0xc0, 0xc3, 0x90, 0x8d, 0x40, 0, 0x90});
            both.assign(f);
            both.insert(both.end(), {0x33, 0xc0, 0xc3});
        }
        std::vector<std::byte> code;
        for (const auto value : both) code.push_back(static_cast<std::byte>(value));
        const auto yours = coff({{".text", code, text_flags, {}}},
                                {{".text", 0, 1, static_symbol}, {"_f", 0, 1, external, function_type}, {"_g", 12, 1, external, function_type}});
        original.finish();
        const auto root = original.save("whole");
        const auto report = image_report(root, folder(root, "objects", {{"a.obj", yours}}));
        const auto& row_f = row(report, "_f");
        need((row_f.value("extent_settled_by", Json()) == "original-code") == (change == Change::None), "The next function has to be the same", &row_f);
    }
}

TEST_CASE(a_proven_end_makes_a_function_exact_with_and_without_a_module)
{
    diffzilla::test::TempDir scratch;
    const auto yours = coff({{".text", body({0x85, 0xc0, 0x74, 4, 0x33, 0xc0, 0xeb, 2, 0x8b, 0xc1, 0xc3}), text_flags, {}}},
                            {{".text", 0, 1, static_symbol}, {"_f", 0, 1, external, function_type}});
    for (const bool owned : {false, true}) {
        Ends original(scratch.path() / (owned ? "owned" : "loose"));
        if (owned) {
            const auto text = std::ranges::find_if(original.project.sections, [](const auto& s) { return s.start.value == 0x1000; })->id;
            original.project.modules = {{"unit", "Unit", "a.obj", "modules/unit.toml"}};
            original.project.contributions = {{"code", "unit", text, Rva{0x1000}, 0xb, SectionKind::Code, 1}};
            original.project.contributions.front().provenance = "made:size-from-object";
            // As Create module records a size that is your object's.
            original.project.schema_version = 3;
            original.project.required_features["create-module"] = 1;
            auto& tables = original.project.extra_tables;
            auto sources = std::ranges::find(tables, std::string("sources.csv"), &CsvDocument::path);
            if (sources == tables.end()) sources = tables.insert(tables.end(), {"sources.csv", {"id", "label", "sha256", "records"}, {}});
            sources->rows.push_back({"made", "Create module", sha256("made"), "1"});
            tables.push_back({"evidence/made.csv", {"id", "kind", "entity", "source", "record", "detail"},
                              {{"made-1", "create-module-v1", "unit", "made", "1", "{}"}}});
            original.symbol("f").contribution_id = "code";
        }
        original.finish();
        const auto root = original.save("whole");
        const auto report = image_report(root, folder(root, "objects", {{"a.obj", yours}}));
        const auto& f = row(report, "_f");
        need(f.at("strict_percent") == 100 && f.at("state") == "matched" && f.at("effective_state") == "matched" &&
                 f.at("target_extent_source") == static_cast<int>(d::ExtentSource::FromObject) &&
                 f.at("extent_confirmed") == true && f.at("extent_settled_by") == "original-code" && f.at("fill_bytes") == 1 &&
                 f.at("difference_summary") == "Exact" && !f.contains("size_missing"),
             "A function whose end the original proves should be exact", &f);
        need(report.at("summary").at("measured").at("functions_exact") == 1 && report.at("summary").at("sizes_settled_by_original_code") == 1 &&
                 !report.at("summary").contains("sizes_settled_by_layout") && report.at("summary").at("bytes_match") == 0,
             "The figures should count it as exact", &report.at("summary"));
        std::erase_if(original.project.symbols, [](const ProjectSymbol& s) { return s.id == "g"; });
        const auto without = original.save("without");
        const auto open = image_report(without, folder(without, "objects", {{"a.obj", yours}}));
        const auto& still = row(open, "_f");
        need(still.at("strict_percent") == 100 && still.at("state") == "bytes-match" && still.at("extent_confirmed") == false &&
                 still.at("size_missing") == Json{{"reason", "unnamed-bytes"}, {"next_name", "_h"}, {"next_rva", 0x1010}, {"rva", 0x100c}, {"bytes", 4}},
             "The row should say which bytes have no name", &still);
        need(open.at("summary").at("measured").at("functions_exact") == 0, "A size with something behind it is not exact");
    }
}
