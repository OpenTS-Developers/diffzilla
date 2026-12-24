#include "diffzilla/export.hpp"
#include "discovery_fixture.hpp"

#include "diffzilla/diff.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/scan.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <random>
#include <stdexcept>
#include <string_view>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
namespace fs = std::filesystem;

using ::diffzilla::test::require;

template<class Function>
void rejects(Function&& function, std::string_view message)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos,
                std::string("unexpected diagnostic: ") + error.what());
        return;
    }
    throw std::runtime_error("expected a refusal containing: " + std::string(message));
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        // Cases run as parallel processes and may read the clock in the same tick, so a random part keeps names apart.
        path = fs::temp_directory_path() / ("diffzilla-export-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned index = 0; index < 2; ++index)
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
}

void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned index = 0; index < 4; ++index)
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
}

constexpr std::size_t text_at(std::uint32_t rva) { return rva - 0x1000 + 0x200; }
constexpr std::size_t data_at(std::uint32_t rva) { return rva - 0x2000 + 0x400; }

// A generated PE32 with two code allocations and one data allocation. Nothing
// here is executed; the bytes are data.
std::vector<std::byte> image_bytes(bool with_resources = false)
{
    std::vector<std::byte> bytes(with_resources ? 0x800 : 0x600);
    constexpr std::size_t pe = 0x80, optional = pe + 24, section_table = optional + 224;
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, with_resources ? 3 : 2);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, 0x1000);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, with_resources ? 0x4000 : 0x3000);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    const auto section = [&](unsigned index, std::string_view name, std::uint32_t rva, std::uint32_t raw,
                             std::uint32_t flags) {
        const auto record = section_table + index * 40;
        for (std::size_t i = 0; i < name.size(); ++i) bytes.at(record + i) = static_cast<std::byte>(name[i]);
        put32(bytes, record + 8, 0x200);
        put32(bytes, record + 12, rva);
        put32(bytes, record + 16, 0x200);
        put32(bytes, record + 20, raw);
        put32(bytes, record + 36, flags);
    };
    section(0, ".text", 0x1000, 0x200, 0x60000020);
    section(1, ".data", 0x2000, 0x400, 0xc0000040);
    if (with_resources) section(2, ".rsrc", 0x3000, 0x600, 0x40000040);
    for (std::size_t index = 0x200; index < 0x400; ++index) bytes[index] = std::byte{0xcc};
    put32(bytes, text_at(0x1004), 0x00402000);
    put32(bytes, text_at(0x1024), 0x00402000);
    put32(bytes, data_at(0x2000), 0x5a5a5a5a);
    return bytes;
}

// Three modules: one that exports, one an undecided reference blocks, and one
// that owns nothing.
Project fixture(const PeImage& image)
{
    Project project;
    project.id = "project";
    project.name = "Export fixture";
    project.image = {"image", "fixture.exe", image.sha256(), 0x400000, 0x3000};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200}, {"data", ".data", Rva{0x2000}, 0x2200}};
    project.modules = {{"m-alpha", "alpha", "alpha.obj", "modules/alpha.toml"},
                       {"m-beta", "beta", "beta.obj", "modules/beta.toml"},
                       {"m-gamma", "gamma", "gamma.obj", "modules/gamma.toml"}};
    project.contributions = {
        {"c-alpha", "m-alpha", "text", Rva{0x1000}, 0x10, SectionKind::Code, 4},
        {"c-beta", "m-beta", "text", Rva{0x1020}, 0x10, SectionKind::Code, 4},
        {"c-data", "m-alpha", "data", Rva{0x2000}, 0x10, SectionKind::Data, 4}};
    project.symbols = {
        {"s-alpha", "_alpha", {}, "c-alpha", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
        {"s-beta", "_beta", {}, "c-beta", Rva{0x1020}, SymbolBinding::External, SymbolKind::Function},
        {"s-data", "_data", {}, "c-data", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data}};
    project.references = {
        {"r-alpha", "c-alpha", Rva{0x1004}, RelocationKind::Dir32, "s-data", 0, Rva{0x2000},
         ReferenceState::Accepted},
        {"r-beta", "c-beta", Rva{0x1024}, RelocationKind::Dir32, "s-data", 0, Rva{0x2000},
         ReferenceState::Unresolved}};
    validate_structure(project);
    return project;
}

ProjectSnapshot published(const Project& project, const fs::path& directory)
{
    save_project_new(project, directory);
    return load_project_snapshot(directory);
}

std::map<std::string, std::vector<std::byte>> package_files(const fs::path& root)
{
    std::map<std::string, std::vector<std::byte>> files;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file()) continue;
        const auto relative = entry.path().lexically_relative(root).generic_u8string();
        files.emplace(std::string(reinterpret_cast<const char*>(relative.data()), relative.size()),
                      read_binary(entry.path()));
    }
    return files;
}

std::string text_of(const fs::path& path)
{
    const auto bytes = read_binary(path);
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::vector<std::vector<std::string>> table(const fs::path& root, const std::string& name)
{
    auto rows = parse_csv(text_of(root / (name + ".csv")));
    require(!rows.empty(), name + ".csv has no header");
    rows.erase(rows.begin());
    return rows;
}

const std::vector<std::string>& unit_of(const std::vector<std::vector<std::string>>& units, std::string_view name)
{
    const auto found = std::ranges::find_if(units, [&](const auto& row) { return row.at(1) == name; });
    require(found != units.end(), "no unit named " + std::string(name));
    return *found;
}

bool contains(std::string_view text, std::string_view fragment)
{
    return text.find(fragment) != std::string_view::npos;
}

void publishes_every_module_as_one_package()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = published(fixture(image), temporary.path / "project");
    const auto out = temporary.path / "all";
    const auto summary = export_project(snapshot, image, out);

    require(summary.units.size() == 3 && summary.exported == 1 && summary.blocked == 1 && summary.empty == 1,
            "wrong whole-project summary");
    require(summary.units[0].name == "alpha" && summary.units[1].name == "beta"
            && summary.units[2].name == "gamma", "units are not in module identity order");
    require(summary.export_id.size() == 64, "the summary carries no export identity");

    const auto units = table(out, "units");
    require(units.size() == 3, "wrong unit row count");
    require(unit_of(units, "alpha").at(2) == "exported" && unit_of(units, "alpha").at(3) == "objects/alpha.obj",
            "the exported unit is not recorded");
    require(unit_of(units, "alpha").at(4) == summary.units[0].sha256, "the unit hash does not match the summary");
    require(unit_of(units, "beta").at(2) == "blocked" && unit_of(units, "beta").at(3).empty()
            && unit_of(units, "beta").at(5) == "1", "the blocked unit is not recorded");
    require(unit_of(units, "gamma").at(2) == "empty" && unit_of(units, "gamma").at(4).empty(),
            "the module owning nothing is not recorded");

    require(std::ranges::any_of(summary.units[0].diagnostics, [](const auto& d) {
        return d.severity == Severity::Warning && d.message == "1 data symbol has no relocation records; its pointers export as numbers";
    }), "Raw data exports do not warn that their pointers remain numbers");
    require(fs::exists(out / "objects" / "alpha.obj"), "the exported object is missing");
    require(!fs::exists(out / "objects" / "beta.obj"), "a blocked module published an object");
    require(!fs::exists(out / "objdiff.json"), "a package with no rebuilt object wrote a configuration");

    const auto validation = table(out, "validation");
    const auto blocked = std::ranges::find_if(validation, [](const auto& row) {
        return row.at(0) == "m-beta" && row.at(1) == "error";
    });
    require(blocked != validation.end() && blocked->at(2) == "unresolved-reference",
            "the blocked unit's diagnostics are not in the package");
    require(std::ranges::none_of(validation, [](const auto& row) { return row.at(0) == "m-gamma"; }),
            "a module owning nothing produced diagnostics");

    const auto manifest = text_of(out / "export.toml");
    require(contains(manifest, "export_scope = \"project\"\nunits = 3\nexported = 1\nblocked = 1\nempty = 1\n"),
            "the manifest does not record the scope and its per-unit counts");
    require(contains(manifest, "export_id = \"" + summary.export_id + "\"\n"),
            "the manifest does not carry the returned export identity");

    const auto repeat = temporary.path / "repeat";
    require(export_project(snapshot, image, repeat).export_id == summary.export_id,
            "a repeated whole-project export changed its identity");
    require(package_files(out) == package_files(repeat), "a repeated whole-project export changed its bytes");
}

// A package below a deep destination has object and table paths beyond
// MAX_PATH; it must publish the same bytes and identity as a shallow one.
void a_deep_destination_publishes_the_same_package()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = published(fixture(image), temporary.path / "project");
    const auto shallow = export_project(snapshot, image, temporary.path / "shallow");
    auto deep = temporary.path;
    while (deep.native().size() < 190) deep /= std::string(40, 'd');
    deep /= "package";
#ifdef _WIN32
    const auto physical = [](const fs::path& path) { return fs::path(L"\\\\?\\" + fs::absolute(path).lexically_normal().native()); };
#else
    const auto physical = [](const fs::path& path) { return path; };
#endif
    fs::create_directories(physical(deep.parent_path()));
    require(deep.native().size() > 200 && deep.native().size() < 248, "Deep destination has the wrong depth");
    const auto summary = export_project(snapshot, image, deep);
    require(summary.export_id == shallow.export_id, "a deep destination changed the export identity");
    require(package_files(physical(deep)) == package_files(temporary.path / "shallow"),
            "a deep destination changed the package bytes");
    std::error_code ignored;
    fs::remove_all(physical(temporary.path), ignored);
}

// A static of a names list has no module until Create module gives it one. The relocation then needs an undefined external.
void a_static_without_a_module_is_exported_as_an_undefined_symbol()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    std::erase_if(project.contributions, [](const auto& c) { return c.id == "c-data"; });
    project.symbols[2].contribution_id.clear();
    project.symbols[2].binding = SymbolBinding::Local;
    const auto one = export_module(published(project, temporary.path / "one"), image, "alpha", temporary.path / "one-out");
    require(one.exported == 1, "a static without a module stops the export");
    const auto object = diff::parse_coff(read_binary(temporary.path / "one-out" / "objects" / "alpha.obj"));
    const auto data = std::ranges::find(object.symbols(), "_data", [](const auto& symbol) { return symbol.name; });
    require(data != object.symbols().end() && !data->section && data->storage_class == 2, "the static is not an undefined external symbol");
    require(one.notes == std::vector<std::string>{"1 static has no module in the mapping, so the exported object refers to it as an external symbol: _data"},
            "the export does not say that a static became external");
    // With two modules it is the static of neither or one of them, and nothing shows which.
    project.references[1].state = ReferenceState::Accepted;
    rejects([&] { (void)export_module(published(project, temporary.path / "two"), image, "alpha", temporary.path / "two-out"); }, "external-local-symbol");
}

void one_module_uses_the_same_package_shape()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = published(fixture(image), temporary.path / "project");
    const auto whole = temporary.path / "all";
    const auto single = temporary.path / "one";
    (void)export_project(snapshot, image, whole);
    const auto summary = export_module(snapshot, image, "alpha", single);

    require(summary.units.size() == 1 && summary.exported == 1 && summary.blocked == 0 && summary.empty == 0,
            "wrong single-module summary");
    require(contains(text_of(single / "export.toml"), "export_scope = \"module\"\nunits = 1\n"),
            "a single-module manifest does not name its scope");
    require(read_binary(single / "objects" / "alpha.obj") == read_binary(whole / "objects" / "alpha.obj"),
            "the same module exported different bytes in the two scopes");
    for (const auto* name : {"contributions", "symbols", "object-symbols"}) {
        auto shared = table(whole, name);
        std::erase_if(shared, [](const auto& row) {
            return std::ranges::none_of(row, [](const auto& cell) { return cell == "m-alpha"; });
        });
        require(table(single, name) == shared, std::string(name) + " differs between the two scopes");
    }
    require(table(single, "units").size() == 1, "a single-module package listed another unit");
}

void a_rebuilt_root_names_the_units_it_finds()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = published(fixture(image), temporary.path / "project");
    const auto rebuilt = temporary.path / "rebuilt";
    require(fs::create_directory(rebuilt), "could not stage rebuilt objects");
    const auto reference = temporary.path / "reference";
    (void)export_project(snapshot, image, reference);
    fs::copy_file(reference / "objects" / "alpha.obj", rebuilt / "alpha.obj");

    const auto out = temporary.path / "compared";
    const auto summary = export_project(snapshot, image, out, rebuilt);
    require(summary.exported == 1, "the rebuilt root changed what exported");
    require(read_binary(out / "rebuilt" / "alpha.obj") == read_binary(rebuilt / "alpha.obj"),
            "the rebuilt object was not copied verbatim");
    require(unit_of(table(out, "units"), "alpha").at(7) == "rebuilt/alpha.obj",
            "the unit row does not name its rebuilt object");
    require(unit_of(table(out, "units"), "beta").at(8).empty(), "a blocked unit claimed a rebuilt object");

    std::ofstream(rebuilt / "beta.obj", std::ios::binary) << "not an object";
    rejects([&] { (void)export_project(snapshot, image, temporary.path / "broken", rebuilt); },
            "rebuilt input must be an i386 COFF object or an OMF object");
    require(!fs::exists(temporary.path / "broken"), "a refused export published its destination");
    // An object of Turbo Assembler or Watcom: a module header and a module end.
    std::ofstream(rebuilt / "alpha.obj", std::ios::binary)
        << std::string("\x80\x0e\x00\x0c" "alpha_unit.c\x00\x8a\x02\x00\x00\x74", 22);
    fs::remove(rebuilt / "beta.obj");
    (void)export_project(snapshot, image, temporary.path / "omf", rebuilt);
    require(read_binary(temporary.path / "omf" / "rebuilt" / "alpha.obj") == read_binary(rebuilt / "alpha.obj"),
            "the OMF object was not copied verbatim");
}

void a_decision_unblocks_its_unit()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    auto project = fixture(image);
    require(decide_references(project, {{"r-beta"}}, ReferenceState::Accepted) == 1, "the decision did not apply");
    const auto snapshot = published(project, temporary.path / "project");
    const auto out = temporary.path / "all";
    const auto summary = export_project(snapshot, image, out, temporary.path / "absent");

    require(summary.exported == 2 && summary.blocked == 0 && summary.empty == 1, "the decision did not unblock beta");
    require(fs::exists(out / "objects" / "beta.obj"), "the decided module published no object");
    require(std::ranges::none_of(table(out, "validation"), [](const auto& row) { return row.at(1) == "error"; }),
            "a clean whole-project export recorded an error");
}

void address_ordered_objects_and_listings()
{
    Temporary temporary;
    auto bytes = image_bytes();
    constexpr std::size_t optional = 0x80 + 24, section_table = optional + 224;
    put32(bytes, optional + 56, 0x11000);
    put32(bytes, section_table + 40 + 12, 0x10000);
    put32(bytes, text_at(0x1004), 0x00410000);
    put32(bytes, text_at(0x1024), 0x00410000);
    const auto image = parse_pe(bytes);
    auto project = fixture(image);
    require(decide_references(project, {{"r-beta"}}, ReferenceState::Accepted) == 1, "the decision did not apply");
    project.image.image_size = image.image_size();
    project.sections[1].start = Rva{0x10000};
    project.sections[1].end = 0x10200;
    const std::map<std::string, std::string> contribution_ids{
        {"c-alpha", "z-code"}, {"c-beta", "m-code"}, {"c-data", "a-data"},
    };
    const std::map<std::string, std::string> symbol_ids{
        {"s-alpha", "z-function"}, {"s-beta", "m-function"}, {"s-data", "a-data-symbol"},
    };
    for (auto& contribution : project.contributions) {
        if (contribution.id == "c-data") contribution.rva = Rva{0x10000};
        contribution.id = contribution_ids.at(contribution.id);
    }
    for (auto& symbol : project.symbols) {
        if (symbol.id == "s-data") symbol.rva = Rva{0x10000};
        symbol.id = symbol_ids.at(symbol.id);
        symbol.contribution_id = contribution_ids.at(symbol.contribution_id);
    }
    for (auto& reference : project.references) {
        reference.contribution_id = contribution_ids.at(reference.contribution_id);
        reference.target_id = symbol_ids.at(reference.target_id);
        reference.observed_target = Rva{0x10000};
    }
    const auto snapshot = published(project, temporary.path / "project");
    const auto out = temporary.path / "all";
    const auto summary = export_project(snapshot, image, out);
    require(summary.exported == 2 && summary.blocked == 0 && summary.empty == 1,
            "Address-order fixture did not export both units");
    const auto contributions = table(out, "contributions");
    require(contributions.size() == 3 && contributions[0].at(1) == "z-code"
            && contributions[1].at(1) == "m-code" && contributions[2].at(1) == "a-data",
            "Contribution listing retained ID or unit-group order");
    require(contributions[0].at(4) == "0x1000" && contributions[1].at(4) == "0x1020"
            && contributions[2].at(4) == "0x10000", "Contribution RVAs were compared as hexadecimal strings");
    require(contributions[0].at(10) == "1" && contributions[2].at(10) == "2",
            "Original section order did not reach the COFF section indices");
    const auto symbols = table(out, "symbols");
    require(symbols.size() == 4 && symbols[0].at(1) == "z-function" && symbols[1].at(1) == "m-function"
            && symbols[2].at(1) == "a-data-symbol" && symbols[3].at(1) == "a-data-symbol",
            "Function/data listing retained ID or unit-group order");
    require(symbols[0].at(6) == "0x1000" && symbols[1].at(6) == "0x1020"
            && symbols[2].at(6) == "0x10000" && symbols[3].at(6) == "0x10000",
            "Symbol RVAs were compared as hexadecimal strings");
    require(symbols[2].at(0) == "m-alpha" && symbols[3].at(0) == "m-beta"
            && symbols[2].at(18) == "2" && symbols[3].at(18) == "0",
            "Equal-address dependency provenance or unit ties changed");
    const auto joins = table(out, "object-symbols");
    require(joins.size() == 4 && joins[0].at(3) == "m-alpha" && joins[0].at(6) == "z-function"
            && joins[1].at(3) == "m-alpha" && joins[1].at(6) == "a-data-symbol"
            && joins[2].at(3) == "m-beta" && joins[2].at(6) == "m-function"
            && joins[3].at(3) == "m-beta" && joins[3].at(6) == "a-data-symbol",
            "Raw-index join rows were reordered with address listings");
    const auto units = table(out, "units");
    require(units[0].at(0) == "m-alpha" && units[1].at(0) == "m-beta" && units[2].at(0) == "m-gamma",
            "Address listing order changed unit identity order");
    require(text_of(out / "export.toml").starts_with("format = \"diffzilla-package\"\nrevision = 2\nexport_mode = "),
            "The manifest does not open with its format and revision");
    const auto single = temporary.path / "single";
    (void)export_module(snapshot, image, "m-alpha", single);
    require(read_binary(out / "objects" / "alpha.obj") == read_binary(single / "objects" / "alpha.obj"),
            "Address ordering changed with export scope");
    for (const auto* name : {"contributions", "symbols", "object-symbols"}) {
        auto rows = table(out, name);
        const auto unit_column = std::string_view(name) == "object-symbols" ? 3 : 0;
        std::erase_if(rows, [&](const auto& row) { return row.at(unit_column) != "m-alpha"; });
        require(rows == table(single, name), "Single-unit address order differs from filtered whole-project rows");
    }
    std::ranges::reverse(project.contributions);
    std::ranges::reverse(project.symbols);
    std::ranges::reverse(project.references);
    const auto reversed = published(project, temporary.path / "reversed-project");
    const auto repeat = temporary.path / "repeat";
    require(export_project(reversed, image, repeat).export_id == summary.export_id
            && package_files(out) == package_files(repeat), "Address-ordered package depends on input permutation");
}

void concrete_code_layout_guards_survive_reload()
{
    for (const auto fallthrough : {false, true}) {
        auto bytes = testing::switch_bytes();
        bytes[0x200] = fallthrough ? std::byte{0x90} : std::byte{0xeb};
        bytes[0x201] = fallthrough ? std::byte{0xc3} : std::byte{0x1e}; bytes[0x220] = std::byte{0xc3};
        const auto image = parse_pe(bytes); auto p = testing::discovery_project(image);
        p.contributions = {{"primary", "module", "text", Rva{0x1000}, fallthrough ? 1u : 2u, SectionKind::Code},
            {"detached", "module", "text", Rva{fallthrough ? 0x1001u : 0x1020u}, 1, SectionKind::Code}};
        const auto code = fallthrough ? "code-fallthrough" : "code-short-edge";
        Temporary temporary; const auto snapshot = published(p, temporary.path / "project");
        const auto diagnostics = check_project(snapshot.project(), "module", &image);
        require(std::ranges::any_of(diagnostics, [&](const auto& d) { return d.code == code; }), "Reload lost a concrete detached-layout hazard");
        rejects([&] { export_module(snapshot, image, "module", temporary.path / "single"); }, code);
        const auto package = export_project(snapshot, image, temporary.path / "all");
        require(package.blocked == 1 && package.exported == 0, "Whole-project export bypassed the concrete code-layout guard");
    }
    const auto image = parse_pe(testing::switch_bytes());
    auto p = testing::discovery_project(image, true);
    Temporary temporary;
    const auto snapshot = published(p, temporary.path / "table");
    rejects([&] { export_module(snapshot, image, "module", temporary.path / "missing-table-fields"); }, "code-table");
}

// The fixture with data symbols of 0x20 bytes from 0x2000 in alpha's data allocation. Each
// has a relocation at its start and the given number of words with `value` after it, at
// offsets 8, 12 and on, that no relocation covers.
struct Tables {
    PeImage image;
    Project project;
};

Tables tables(const std::vector<std::pair<std::string, unsigned>>& symbols, std::uint32_t value = 0x00401000,
              const std::vector<std::pair<std::uint32_t, std::uint32_t>>& words = {})
{
    auto bytes = image_bytes();
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        const auto at = static_cast<std::uint32_t>(0x2000 + 0x20 * index);
        put32(bytes, data_at(at), 0x00400000 + at);
        for (unsigned word = 0; word < symbols[index].second; ++word) put32(bytes, data_at(at + 8 + 4 * word), value);
    }
    for (const auto& [at, word] : words) put32(bytes, data_at(at), word);
    Tables result{parse_pe(bytes), {}};
    result.project = fixture(result.image);
    auto& project = result.project;
    project.contributions[2].size = 0x20 * symbols.size();
    for (std::size_t index = 0; index < symbols.size(); ++index) {
        const auto at = static_cast<std::uint32_t>(0x2000 + 0x20 * index);
        const auto id = index == 0 ? std::string("s-data") : "s-table-" + std::to_string(index);
        if (index == 0) { project.symbols[2].name = symbols[0].first; project.symbols[2].size = 0x20; }
        else project.symbols.push_back({id, symbols[index].first, {}, "c-data", Rva{at}, SymbolBinding::External,
                                        SymbolKind::Data, 0x20});
        project.references.push_back({"r-table-" + std::to_string(index), "c-data", Rva{at}, RelocationKind::Dir32, id, 0,
                                      Rva{at}, ReferenceState::Accepted});
    }
    validate_structure(project);
    return result;
}

std::vector<std::string> warnings(const ExportUnit& unit, std::string_view code)
{
    std::vector<std::string> found;
    for (const auto& diagnostic : unit.diagnostics)
        if (diagnostic.severity == Severity::Warning && diagnostic.code == code) {
            require(diagnostic.entity_id == unit.module_id && diagnostic.module_id == unit.module_id,
                    "A pointer warning does not belong to its module");
            found.push_back(diagnostic.message);
        }
    return found;
}

std::vector<std::string> pointer_warnings(const Tables& tables, const fs::path& root)
{
    fs::create_directories(root);
    const auto snapshot = published(tables.project, root / "project");
    const auto summary = export_module(snapshot, tables.image, "m-alpha", root / "out");
    require(summary.exported == 1, "The module with possible pointers did not export");
    return warnings(summary.units.at(0), "possible-pointers-without-relocation");
}

void possible_pointers_export_as_numbers_warning()
{
    Temporary temporary;
    const auto one = tables({{"_tableB", 1}});
    const auto snapshot = published(one.project, temporary.path / "project");
    const auto summary = export_module(snapshot, one.image, "m-alpha", temporary.path / "out");
    require(summary.exported == 1 && summary.units.size() == 1, "A possible pointer stopped the module from exporting");
    require(warnings(summary.units[0], "possible-pointers-without-relocation") == std::vector<std::string>{
                "1 possible pointer in _tableB exports as a number. Review it in the mapper's Possible pointers panel."},
            "One possible pointer does not give one warning with the one-symbol text");
    require(warnings(summary.units[0], "data-without-relocation-evidence").empty(),
            "A data symbol with a relocation was reported as having none");
    const auto validation = table(temporary.path / "out", "validation");
    require(std::ranges::count_if(validation, [](const auto& row) {
        return row.at(1) == "warning" && row.at(2) == "possible-pointers-without-relocation";
    }) == 1, "The package does not list the warning once");

    Temporary more;
    require(pointer_warnings(tables({{"_tableB", 3}}), more.path / "three") == std::vector<std::string>{
                "3 possible pointers in _tableB export as numbers. Review them in the mapper's Possible pointers panel."},
            "Several possible pointers in one symbol have the wrong text");
}

void possible_pointer_warning_clears_when_the_relocation_is_made()
{
    for (const auto state : {ReferenceState::Accepted, ReferenceState::Rejected}) {
        Temporary temporary;
        auto made = tables({{"_tableB", 1}});
        made.project.references.push_back({"r-made", "c-data", Rva{0x2008}, RelocationKind::Dir32,
            state == ReferenceState::Accepted ? "s-alpha" : "", 0, Rva{0x1000}, state});
        validate_structure(made.project);
        require(pointer_warnings(made, temporary.path).empty(),
                state == ReferenceState::Accepted ? "A made relocation did not clear the warning"
                                                  : "A struck-out relocation did not clear the warning");
    }
}

void a_value_outside_the_image_does_not_warn()
{
    for (const std::uint32_t value : {0x7u, 0x00403000u, 0x003fffffu}) {
        Temporary temporary;
        require(pointer_warnings(tables({{"_tableB", 2}}, value), temporary.path).empty(),
                "A value outside the image was counted as a possible pointer");
    }
}

void a_symbol_without_relocations_is_reported_once()
{
    Temporary temporary;
    auto raw = tables({{"_tableB", 2}});
    std::erase_if(raw.project.references, [](const auto& reference) { return reference.id == "r-table-0"; });
    const auto snapshot = published(raw.project, temporary.path / "project");
    const auto summary = export_module(snapshot, raw.image, "m-alpha", temporary.path / "out");
    require(warnings(summary.units.at(0), "data-without-relocation-evidence") == std::vector<std::string>{
                "1 data symbol has no relocation records; its pointers export as numbers"},
            "A data symbol without relocations lost its warning");
    require(warnings(summary.units.at(0), "possible-pointers-without-relocation").empty(),
            "A data symbol without relocations was reported twice");

    auto bytes = image_bytes(true);
    put32(bytes, 0x600, 0x3008);
    put32(bytes, 0x604, 0x00402000);
    put32(bytes, 0x608, 0x2010);
    const auto image = parse_pe(std::move(bytes));
    auto project = fixture(image);
    project.image.image_size = image.image_size();
    project.sections.push_back({"rsrc", ".rsrc", Rva{0x3000}, 0x3200});
    project.modules.push_back({"m-resources", "resources", "resources.obj", "modules/resources.toml",
                               ModuleOrigin::Resources});
    project.contributions.push_back({"c-resources", "m-resources", "rsrc", Rva{0x3000}, 12,
                                     SectionKind::ReadOnlyData, 4});
    project.symbols.push_back({"s-in-tree", "_in_tree", {}, "c-resources", Rva{0x3000},
                               SymbolBinding::External, SymbolKind::Data, 4});
    project.symbols.push_back({"s-outside-tree", "_outside_tree", {}, "c-resources", Rva{0x3004},
                               SymbolBinding::External, SymbolKind::Data, 4});
    project.symbols.push_back({"s-directory-entry", "_directory_entry", {}, "c-resources", Rva{0x3008},
                               SymbolBinding::External, SymbolKind::Data, 4});
    const auto resource_snapshot = published(project, temporary.path / "resource-project");
    const auto resources = export_module(resource_snapshot, image, "m-resources", temporary.path / "resources");
    const auto& unit = resources.units.at(0);
    require(warnings(unit, "resource-tree-offset") == std::vector<std::string>{
                "1 resource tree offset exports as a plain number. Relinking .rsrc byte for byte requires a resource compiler step."},
            "An in-tree RVA did not get the resource tree offset warning");
    require(warnings(unit, "data-without-relocation-evidence").empty(),
            "A resources module got a relocation warning for words the loader never relocates");
}

void many_symbols_are_listed_compactly()
{
    Temporary temporary;
    require(pointer_warnings(tables({{"_tableB", 3}, {"_names", 2}}), temporary.path / "two") == std::vector<std::string>{
                "5 possible pointers in 2 data symbols export as numbers: _tableB (3) and _names (2). "
                "Review them in the mapper's Possible pointers panel."},
            "Two symbols have the wrong text");
    require(pointer_warnings(tables({{"_icons", 1}, {"_names", 2}, {"_tableB", 3}}), temporary.path / "three")
                == std::vector<std::string>{"6 possible pointers in 3 data symbols export as numbers: _tableB (3), "
                                            "_names (2) and _icons (1). Review them in the mapper's Possible pointers panel."},
            "Three symbols are not listed by count");
    require(pointer_warnings(tables({{"_icons", 1}, {"_tableB", 5}, {"_names", 4}, {"_flags", 1}, {"_sizes", 1}}),
                             temporary.path / "five")
                == std::vector<std::string>{"12 possible pointers in 5 data symbols export as numbers: _tableB (5), "
                                            "_names (4), _icons (1) and 2 more. Review them in the mapper's Possible pointers panel."},
            "Five symbols are not listed compactly by count, then address");
}

void the_warning_count_matches_the_possible_pointers_panel()
{
    Temporary temporary;
    const auto five = tables({{"_icons", 1}, {"_tableB", 5}, {"_names", 4}, {"_flags", 1}, {"_sizes", 1}});
    const auto snapshot = published(five.project, temporary.path / "project");
    const auto summary = export_module(snapshot, five.image, "m-alpha", temporary.path / "out");
    const auto found = warnings(summary.units.at(0), "possible-pointers-without-relocation");
    require(found.size() == 1, "The module has no pointer warning");
    const auto view = ProjectReadView::retain(ProjectRevision(snapshot));
    detail::DataPointerHintsWork work;
    const auto hints = detail::data_pointer_hints_for_module(view, five.image, Rva{0}, 0x3000, "m-alpha", &work);
    const auto in_symbols = std::ranges::count_if(hints, [](const auto& hint) {
        return hint.source.value >= 0x2000 && hint.source.value < 0x2000 + 0x20 * 5;
    });
    require(in_symbols == 12 && found[0].starts_with(std::to_string(in_symbols) + " possible pointers "),
            "The warning count differs from the Possible pointers panel");

    // An alias of _tableB with no size covers the same words, and a symbol inside _names covers three of its words.
    // The panel lists each word once, so the warning counts it once, for the first symbol that covers it.
    Temporary shared;
    auto covered = tables({{"_icons", 1}, {"_tableB", 5}, {"_names", 4}, {"_flags", 1}, {"_sizes", 1}}, 0x00401000,
                          {{0x2044, 0x00402040}});
    covered.project.symbols.push_back({"s-alias", "_tableB_alias", {}, "c-data", Rva{0x2020}, SymbolBinding::External,
                                       SymbolKind::Data});
    covered.project.symbols.push_back({"s-inner", "_names_inner", {}, "c-data", Rva{0x2044}, SymbolBinding::External,
                                       SymbolKind::Data, 0x10});
    covered.project.references.push_back({"r-inner", "c-data", Rva{0x2044}, RelocationKind::Dir32, "s-table-2", 0,
                                          Rva{0x2040}, ReferenceState::Accepted});
    validate_structure(covered.project);
    const auto covered_snapshot = published(covered.project, shared.path / "project");
    const auto covered_summary = export_module(covered_snapshot, covered.image, "m-alpha", shared.path / "out");
    const auto covered_view = ProjectReadView::retain(ProjectRevision(covered_snapshot));
    const auto covered_hints = detail::data_pointer_hints_for_module(covered_view, covered.image, Rva{0}, 0x3000, "m-alpha", nullptr);
    const auto covered_count = std::ranges::count_if(covered_hints, [](const auto& hint) {
        return hint.source.value >= 0x2000 && hint.source.value < 0x2000 + 0x20 * 5;
    });
    require(covered_count == 12 &&
                warnings(covered_summary.units.at(0), "possible-pointers-without-relocation") == std::vector<std::string>{
                    "12 possible pointers in 5 data symbols export as numbers: _tableB (5), _names (4), _icons (1) and 2 more. "
                    "Review them in the mapper's Possible pointers panel."},
            "A word two data symbols cover was counted twice");
}

void only_selected_modules_are_scanned()
{
    Temporary temporary;
    auto two = tables({{"_tableB", 2}});
    require(decide_references(two.project, {{"r-beta"}}, ReferenceState::Accepted) == 1, "the decision did not apply");
    const auto snapshot = published(two.project, temporary.path / "project");
    const auto beta = export_module(snapshot, two.image, "m-beta", temporary.path / "beta");
    require(beta.units.size() == 1 && warnings(beta.units[0], "possible-pointers-without-relocation").empty(),
            "Exporting one module reported another module's possible pointers");
    const auto whole = export_project(snapshot, two.image, temporary.path / "all");
    require(warnings(whole.units.at(0), "possible-pointers-without-relocation").size() == 1
                && warnings(whole.units.at(1), "possible-pointers-without-relocation").empty(),
            "A whole-project export put the warning on the wrong module");
}

void refuses_what_it_cannot_publish()
{
    Temporary temporary;
    const auto image = parse_pe(image_bytes());
    const auto snapshot = published(fixture(image), temporary.path / "project");
    const auto out = temporary.path / "all";
    (void)export_project(snapshot, image, out);
    rejects([&] { (void)export_project(snapshot, image, out); }, "export requires a new output directory");

    Project bare;
    bare.id = "bare";
    bare.name = "No modules";
    bare.image = {"image", "fixture.exe", image.sha256(), 0x400000, 0x3000};
    const auto empty = published(bare, temporary.path / "bare");
    rejects([&] { (void)export_project(empty, image, temporary.path / "nothing"); },
            "the project owns no module to export");
    require(!fs::exists(temporary.path / "nothing"), "a refused export published its destination");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"publishes_every_module_as_one_package", publishes_every_module_as_one_package},
        {"a_static_without_a_module_is_exported_as_an_undefined_symbol", a_static_without_a_module_is_exported_as_an_undefined_symbol},
        {"one_module_uses_the_same_package_shape", one_module_uses_the_same_package_shape},
        {"a_deep_destination_publishes_the_same_package", a_deep_destination_publishes_the_same_package},
        {"a_rebuilt_root_names_the_units_it_finds", a_rebuilt_root_names_the_units_it_finds},
        {"a_decision_unblocks_its_unit", a_decision_unblocks_its_unit},
        {"address_ordered_objects_and_listings", address_ordered_objects_and_listings},
        {"refuses_what_it_cannot_publish", refuses_what_it_cannot_publish},
        {"concrete_code_layout_guards_survive_reload", concrete_code_layout_guards_survive_reload},
        {"possible_pointers_export_as_numbers_warning", possible_pointers_export_as_numbers_warning},
        {"possible_pointer_warning_clears_when_the_relocation_is_made", possible_pointer_warning_clears_when_the_relocation_is_made},
        {"a_value_outside_the_image_does_not_warn", a_value_outside_the_image_does_not_warn},
        {"a_symbol_without_relocations_is_reported_once", a_symbol_without_relocations_is_reported_once},
        {"many_symbols_are_listed_compactly", many_symbols_are_listed_compactly},
        {"the_warning_count_matches_the_possible_pointers_panel", the_warning_count_matches_the_possible_pointers_panel},
        {"only_selected_modules_are_scanned", only_selected_modules_are_scanned},
    });
}
