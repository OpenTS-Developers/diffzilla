// Constants that Watcom gives no name, which compare by contents and order.
#include "diffzilla/image.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/scan.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_report_project.hpp"
#include "json.hpp"
#include "named_index.hpp"
#include "sha256.hpp"
#include "table_leads_fixture.hpp"
#include "test_case.hpp"

#include <fstream>
#include <map>

namespace
{
using namespace diffzilla;
using namespace std::string_view_literals;
using testing::LeadCodeFixture;
using test::require;
namespace d = diffzilla::diff;
using Uses = std::vector<std::uint32_t>;

std::vector<std::byte> bytes_of(std::string_view text)
{
    std::vector<std::byte> out;
    for (const char c : text) out.push_back(static_cast<std::byte>(c));
    return out;
}
// Functions first_, second_ and so on. Each pushes the addresses of some constants. `number`: a value that second_ loads.
LeadCodeFixture code(std::string_view constants, const std::vector<Uses>& functions, unsigned number = 0)
{
    LeadCodeFixture f;
    f.constant_bytes = bytes_of(constants);
    for (std::size_t n = 0; n < functions.size(); ++n) {
        f.name(n ? "second_" : "first_");
        for (const auto offset : functions[n]) {
            f.code({0x68});
            f.address(LeadCodeFixture::constants + offset);
        }
        if (n && number) f.code({0xb0, number});
        f.code({0xc3});
        while (f.size() % 4) f.code({0x90});
    }
    return f;
}
d::Result compared(const LeadCodeFixture& original, const LeadCodeFixture& yours, std::string compiler = "watcom10.6",
                   std::optional<std::uint32_t> named = {})
{
    const auto bytes = original.image();
    const test::TempDir temporary("unnamed-data");
    auto project = original.project(bytes, std::move(compiler));
    if (named) project.symbols.push_back({"value", "value", {}, {}, Rva{*named}, SymbolBinding::External, SymbolKind::Data, 0x100});
    save_project_new(project, temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const auto image = parse_pe(bytes);
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto object = d::parse_coff(yours.object(), d::object_limits(model.toolchain()));
    const auto inputs = d::no_module_inputs(model, image, listing, *index, "first_", object, d::find_definition(object, "first_").value());
    auto options = d::configured_options(model.diff_configuration());
    options.toolchain = model.toolchain();
    return d::compare(inputs.original, inputs.yours, options);
}
bool same(const d::Result& result) { return result.complete && result.strict_percent == 100; }

void a_constant_compares_by_its_contents()
{
    const auto original = code("a longer text\0\0\0one\0"sv, {{16}});
    const auto result = compared(original, code("short\0one\0"sv, {{6}}));
    require(same(result) && result.unnamed_links.size() == 1 && result.unnamed_links[0].offset == 6
                && result.unnamed_links[0].address == LeadCodeFixture::base + LeadCodeFixture::constants + 16,
            "the same text at another offset differs");
    require(std::ranges::any_of(result.annotations, [](const auto& a) { return a.message.starts_with("1 constant without a name matches"); }),
            "the result does not say that contents decided");
    require(!same(compared(original, code("short\0two\0"sv, {{6}}))), "another text matches");
    require(!same(compared(original, code("short\0on\0"sv, {{6}}))), "a shorter text matches");
    require(!same(compared(original, code("short\0one more\0"sv, {{6}}))), "a longer text matches");

    // The original reads an address in a symbol of known size as that symbol and a distance.
    require(same(compared(original, code("short\0one\0"sv, {{6}}), "watcom10.6", 0x2000)), "the same text inside a symbol differs");

    // Not a text, so all bytes up to the next thing that something refers to count.
    const auto number = code("\0\0\0\0\0\0\xf8\x3f\1\2\3\4"sv, {{0, 8}});
    require(same(compared(number, code("\1\1\1\1\0\0\0\0\0\0\xf8\x3f\1\2\3\4"sv, {{4, 12}}))), "the same number differs");
    require(!same(compared(number, code("\0\0\0\0\0\0\xf0\x3f\1\2\3\4"sv, {{0, 8}}))), "another number matches");
}
void a_constant_counts_up_to_the_next_one()
{
    const auto differ = [](std::string_view original, std::string_view yours, const char* what) {
        require(same(compared(code(original, {{0}}), code(original, {{0}}))), std::string(what) + ": the same constant differs");
        const auto result = compared(code(original, {{0}}), code(yours, {{0}}));
        require(!same(result) && result.unnamed_links.empty(), std::string(what) + ": another constant matches");
    };
    differ("H\0e\0l\0l\0o\0\0\0"sv, "H\0e\0l\0p\0!\0\0\0"sv, "wide text");
    const auto map = compared(code("Maps\0*.map\0\0"sv, {{0}}), code("Maps\0*.sav\0\0"sv, {{0}}));
    require(std::ranges::any_of(map.rows, [](const auto& row) {
        return std::ranges::find(row.causes, "The text is the same, but the bytes after it differ") != row.causes.end();
    }), "the row does not say that only the bytes after the text differ");
    differ("Maps\0*.map\0\0"sv, "Maps\0*.sav\0\0"sv, "text with a zero in it");
    differ("A\0\0\0\1\0\0\0\2\0\0\0"sv, "A\0\0\0\7\0\0\0\x8\0\0\0"sv, "table of numbers");
    const auto number = code("A\0\0\0\7\0\0\0"sv, {{0}});
    auto pointer = number;
    pointer.constant_fields[4] = LeadCodeFixture::text;
    require(!same(compared(number, pointer)), "a number and an address match");
}
void a_named_global_is_not_a_constant()
{
    const auto original = code("\0\0\0\0\0\0\0\x3f"sv, {{4}});
    require(same(compared(original, original)), "the same number differs");
    const auto result = compared(original, original, "watcom10.6", LeadCodeFixture::constants + 4);
    require(!same(result) && result.unnamed_links.empty(), "a global that the mapping names matches a constant");
    require(std::ranges::any_of(result.rows, [](const auto& row) {
        return std::ranges::any_of(row.causes, [](const auto& cause) { return cause.starts_with("The original has value here."); });
    }) && std::ranges::any_of(result.annotations, [](const auto& note) { return note.message.find("The original has value here.") != std::string::npos; }),
            "neither the row nor the comparison says why");
    // Also a text.
    const auto text = code("tag\0"sv, {{0}});
    require(same(compared(text, text)) && !same(compared(text, text, "watcom10.6", LeadCodeFixture::constants)), "a named text matches");
}
void constants_have_to_be_in_the_same_order()
{
    const auto original = code("tag\0tag\0"sv, {{0, 4}});
    require(same(compared(original, code("x\0tag\0tag\0"sv, {{2, 6}}))), "equal texts in the same order differ");
    const auto swapped = compared(original, code("tag\0tag\0"sv, {{4, 0}}));
    require(!same(swapped), "equal texts in another order match");
    require(std::ranges::any_of(swapped.rows, [](const auto& row) {
        return std::ranges::any_of(row.causes, [](const auto& cause) { return cause.find("another order") != std::string::npos; });
    }), "the row does not say why");
    require(!same(compared(original, code("tag\0tag\0"sv, {{0, 0}}))), "one constant matches at two addresses");
}
void a_constant_with_an_address_in_it_is_not_matched()
{
    auto original = code("\0\0\0\0\7\0\0\0"sv, {{0}});
    require(same(compared(original, original)), "the same number differs");
    auto yours = original;
    yours.constant_fields[4] = LeadCodeFixture::text;
    require(!same(compared(original, yours)), "a constant with a relocation in it matches");
}
void another_compiler_does_not_match_by_contents()
{
    const auto original = code("a longer text\0\0\0one\0"sv, {{16}});
    const auto result = compared(original, code("short\0one\0"sv, {{6}}), "msvc6");
    require(!same(result) && result.unnamed_links.empty(), "a Microsoft project matched a constant by its contents");
}
// The functions in module m. Their addresses are relocations to a symbol that starts in front of the constants, or to an
// allocation without a symbol that starts at `allocation`.
Project with_references(const LeadCodeFixture& original, const std::vector<std::byte>& bytes, std::optional<std::uint32_t> allocation = {})
{
    auto project = original.owned(bytes);
    if (allocation) {
        const auto section = std::ranges::find_if(project.sections, [](const LogicalSection& s) {
            return s.start.value <= LeadCodeFixture::constants && s.end > LeadCodeFixture::constants; });
        project.contributions.push_back({"d", "m", section->id, Rva{*allocation}, 4, SectionKind::Data, 1});
        for (const auto [field, target] : original.fields)
            project.references.push_back({"at-" + std::to_string(field), "c", Rva{LeadCodeFixture::text + field}, RelocationKind::Dir32,
                                          "anchor:d", target - *allocation, Rva{target}, diffzilla::ReferenceState::Accepted});
        return project;
    }
    project.symbols.push_back({"value", "value", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data, 0x100});
    for (const auto [field, target] : original.fields)
        project.references.push_back({"at-" + std::to_string(field), "c", Rva{LeadCodeFixture::text + field}, RelocationKind::Dir32,
                                      "value", target - 0x2000, Rva{target}, diffzilla::ReferenceState::Accepted});
    return project;
}
void a_stored_distance_does_not_hide_a_named_global()
{
    // The relocation has the target value and a distance, and Score starts at that address.
    const auto original = code("\0\0\0\0\0\0\0\x3f"sv, {{4}});
    const auto bytes = original.image();
    const auto image = parse_pe(bytes);
    for (const bool allocation : {false, true}) for (const bool named : {false, true}) {
        const test::TempDir temporary("unnamed-data");
        auto project = with_references(original, bytes, allocation ? std::optional(LeadCodeFixture::constants + 4) : std::nullopt);
        if (named) project.symbols.push_back({"score", "Score", {}, {}, Rva{LeadCodeFixture::constants + 4}, SymbolBinding::External, SymbolKind::Data});
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const Listing listing(model, &image);
        auto target = d::project_symbol_input(model, image, listing, "first_");
        const auto object = d::parse_coff(original.object(), d::object_limits(model.toolchain()));
        const auto base = d::read_rebuilt_symbol(object, d::find_definition(object, "first_").value());
        d::match_unnamed_data(target, base, object, image, model.toolchain());
        auto options = d::configured_options(model.diff_configuration());
        options.toolchain = model.toolchain();
        const auto result = d::compare(target, base, options);
        require(same(result) != named, named ? "a named global matches a constant" : "the same number differs");
        require(!named || std::ranges::any_of(result.annotations, [](const auto& note) { return note.message.find("The original has Score here.") != std::string::npos; }),
                "the comparison does not give the name");
    }
}
std::string text_of(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream), {});
}
// The package without some lines of its manifest, with a correct export ID.
void remove_keys(const std::filesystem::path& package, std::initializer_list<std::string_view> keys)
{
    auto manifest = text_of(package / "export.toml");
    for (const auto key : keys) manifest.erase(manifest.find(key), key.size());
    manifest.erase(manifest.find("export_id = "));
    std::map<std::string, std::string> files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(package))
        if (entry.is_regular_file()) files[entry.path().lexically_relative(package).generic_string()] = text_of(entry.path());
    files["export.toml"] = manifest;
    detail::Sha256 framed;
    const auto length = [&](std::uint64_t value) {
        std::string encoded(8, '\0');
        for (unsigned i = 0; i < 8; ++i) encoded[i] = static_cast<char>(value >> (8 * i));
        framed.update(encoded);
    };
    for (const auto& [name, bytes] : files) {
        length(name.size()); framed.update(name);
        length(bytes.size()); framed.update(bytes);
    }
    std::ofstream(package / "export.toml", std::ios::binary) << manifest << "export_id = \"" << framed.finish() << "\"\n";
}
// The package as a build before symbol-places-v1 wrote it.
void make_older(const std::filesystem::path& package)
{
    std::filesystem::remove(package / "symbol-places-v1.csv");
    remove_keys(package, {"symbol_place_version = 1\n"});
}
void a_package_with_a_table_in_front_of_a_function_needs_a_compiler()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("unnamed-data");
    auto project = code.owned(bytes);
    testing::symbol_of(project, "select_").lead = 12;
    project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
    derive_format_state(project);
    (void)scan_references(project, image, {"m"});
    save_project_new(project, temporary.path() / "project");
    const auto folder = temporary.path() / "package";
    export_project(load_project_snapshot(temporary.path() / "project"), image, folder);
    (void)d::load_package(folder);
    make_older(folder);
    remove_keys(folder, {"compiler = \"watcom10.6\"\n"});
    std::string refusal;
    try {
        (void)d::load_package(folder);
    } catch (const std::exception& error) {
        refusal = error.what();
    }
    require(refusal.find("the package does not say which compiler puts them there") != std::string::npos, "loaded, or refused for another reason: " + refusal);
}
void a_package_knows_the_named_globals_of_its_project()
{
    const auto original = code("\0\0\0\0\0\0\0\x3f"sv, {{4}});
    const auto bytes = original.image();
    const auto image = parse_pe(bytes);
    for (const bool allocation : {false, true}) for (const bool named : {false, true}) {
        const test::TempDir temporary("unnamed-data");
        auto project = with_references(original, bytes, allocation ? std::optional(LeadCodeFixture::constants + 4) : std::nullopt);
        if (named) project.symbols.push_back({"score", "Score", {}, {}, Rva{LeadCodeFixture::constants + 4}, SymbolBinding::External, SymbolKind::Data});
        save_project_new(project, temporary.path() / "project");
        const auto folder = temporary.path() / "package";
        export_project(load_project_snapshot(temporary.path() / "project"), image, folder);
        const auto result = [&] {
            const auto package = d::load_package(folder);
            const auto object = d::parse_coff(original.object(), d::object_limits(package.identity().compiler));
            const auto& symbol = package.select(package.units()[0].id, "first_");
            auto target = package.input(symbol);
            auto base = package.read_base(symbol, object, package.select_base_pair(symbol, object).index);
            package.apply_compiler_rules(symbol, target, base, object, d::find_definition(object, base.name).value(), &image);
            d::CompareOptions options;
            options.toolchain = package.identity().compiler;
            return d::compare(target, base, options);
        };
        require(same(result()) != named, named ? "a named global matches a constant in a package" : "the same number differs in a package");
        make_older(folder);
        const auto older = result();
        require(!same(older) && std::ranges::any_of(older.annotations, [](const auto& note) { return note.message.find("Export it again") != std::string::npos; }),
                "an older package matches a constant, or doesn't say why not");
    }
}
void a_project_report_says_that_the_order_is_not_checked()
{
    const auto original = code("tag\0tag\0"sv, {{0}, {4}});
    const auto bytes = original.image();
    const test::TempDir temporary("unnamed-data");
    save_project_new(with_references(original, bytes), temporary.path() / "project");
    const auto object = original.object();
    std::ofstream(temporary.path() / "module.obj", std::ios::binary)
        .write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
    d::ProjectReportOptions options;
    options.rebuilt_root = temporary.path();
    const auto report = d::project_report(load_project_read_view(temporary.path() / "project"), parse_pe(bytes), options);
    require(report.text.find("2 symbols match constants by contents; order not checked across functions\n") != std::string::npos,
            "the text does not say it: " + report.text);
}
void a_module_needs_no_symbol_and_no_reference_for_a_constant()
{
    // A names list has no name for the constant, so a scan leaves the operand out.
    const auto original = code("short\0one\0"sv, {{6}});
    const auto bytes = original.image();
    const auto image = parse_pe(bytes);
    const auto of = [&](const LeadCodeFixture& yours, std::optional<ProjectSymbol> symbol = {}, std::string compiler = "watcom10.6") {
        const test::TempDir temporary("unnamed-data");
        auto project = original.owned(bytes, std::move(compiler));
        if (symbol) project.symbols.push_back(*symbol);
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const Listing listing(model, &image);
        auto target = d::project_symbol_input(model, image, listing, "first_");
        const auto object = d::parse_coff(yours.object(), d::object_limits(model.toolchain()));
        const auto base = d::read_rebuilt_symbol(object, d::find_definition(object, "first_").value());
        d::match_unnamed_data(target, base, object, image, model.toolchain());
        auto options = d::configured_options(model.diff_configuration());
        options.toolchain = model.toolchain();
        return d::compare(target, base, options);
    };
    require(same(of(original)) && same(of(code("one\0"sv, {{0}}))), "the same text differs");
    require(!same(of(code("short\0two\0"sv, {{6}}))), "another text matches");
    // With a symbol there, the mapping lacks a reference, and only a scan adds one.
    require(!same(of(original, ProjectSymbol{"value", "value", {}, {}, Rva{LeadCodeFixture::constants}, SymbolBinding::External, SymbolKind::Data, 0x40})),
            "an operand that leads to a symbol compares as a constant");
    require(!same(of(original, {}, "msvc6")), "a Microsoft project changed");
}
void functions_of_an_object_have_to_agree()
{
    const auto rows = [](const LeadCodeFixture& original, const LeadCodeFixture& yours, bool masked = false) {
        const auto bytes = original.image();
        const test::TempDir temporary("unnamed-data");
        auto project = masked ? with_references(original, bytes) : original.project(bytes);
        if (masked) {
            // The value that second_ loads.
            const auto second = std::ranges::find(project.symbols, "second_", &ProjectSymbol::name);
            DiffMask mask;
            mask.id = "value";
            mask.image_sha256 = project.image.sha256;
            mask.unit = "m";
            mask.symbol = second->id;
            mask.offset = 6;
            mask.size = 1;
            mask.note = "The value is another one here";
            project.diff_configuration = with_diff_mask(project.diff_configuration, mask);
        }
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const auto object = yours.object();
        const auto file = temporary.path() / "module.obj";
        std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        if (masked) options.input_unit = "m";
        std::map<std::string, nlohmann::json> out;
        const auto report = nlohmann::json::parse(d::image_mode_report(model, parse_pe(bytes), options).json);
        for (const auto& row : report.at("symbols")) out[row.at("name").get<std::string>()] = row;
        return out;
    };
    const auto original = code("tag\0tag\0"sv, {{0}, {4}});
    for (auto& [name, row] : rows(original, original))
        if (name == "first_" || name == "second_") {
            require(row.at("strict_percent") == 100, name + " does not match itself");
            require(row.at("annotations").dump().find("by contents") != std::string::npos
                        && row.at("annotations").dump().find("Only an image report") == std::string::npos,
                    "the image report says that only an image report checks the order");
        }
    const auto swapped = code("tag\0tag\0"sv, {{4}, {0}});
    require(same(compared(original, swapped)), "one function alone cannot show the order");
    auto found = rows(original, swapped);
    for (const auto* name : {"first_", "second_"}) {
        const auto& row = found.at(name);
        require(row.at("state") == "incomplete" && row.at("strict_percent").is_null()
                    && row.at("diagnostics").dump().find("disagree on where the constant at CONST+0x") != std::string::npos,
                std::string(name) + " matches although the constants are swapped: " + row.dump());
    }

    // The same when second_ matches only through a mask.
    const auto one = code("tag\0tag\0"sv, {{0}, {4}}, 1);
    auto row = rows(one, code("tag\0tag\0"sv, {{0}, {4}}, 2), true).at("second_");
    require(row.at("effective_state") == "masked-match", "the mask does not make second_ match: " + row.dump());
    row = rows(one, code("tag\0tag\0"sv, {{4}, {0}}, 2), true).at("second_");
    require(row.at("effective_state") == "incomplete" && row.at("effective_strict_percent").is_null(), "second_ matches through a mask: " + row.dump());
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_constant_compares_by_its_contents", a_constant_compares_by_its_contents},
        {"a_constant_counts_up_to_the_next_one", a_constant_counts_up_to_the_next_one},
        {"a_constant_with_an_address_in_it_is_not_matched", a_constant_with_an_address_in_it_is_not_matched},
        {"a_module_needs_no_symbol_and_no_reference_for_a_constant", a_module_needs_no_symbol_and_no_reference_for_a_constant},
        {"a_named_global_is_not_a_constant", a_named_global_is_not_a_constant},
        {"a_package_knows_the_named_globals_of_its_project", a_package_knows_the_named_globals_of_its_project},
        {"a_package_with_a_table_in_front_of_a_function_needs_a_compiler", a_package_with_a_table_in_front_of_a_function_needs_a_compiler},
        {"a_project_report_says_that_the_order_is_not_checked", a_project_report_says_that_the_order_is_not_checked},
        {"a_stored_distance_does_not_hide_a_named_global", a_stored_distance_does_not_hide_a_named_global},
        {"another_compiler_does_not_match_by_contents", another_compiler_does_not_match_by_contents},
        {"constants_have_to_be_in_the_same_order", constants_have_to_be_in_the_same_order},
        {"functions_of_an_object_have_to_agree", functions_of_an_object_have_to_agree},
    });
}
