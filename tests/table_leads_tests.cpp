// Jump tables that Watcom puts in front of functions: leads of functions, and the proof of a table.
#include "diffzilla/scan.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/discovery.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/listing.hpp"
#include "diff_project.hpp"
#include "named_index.hpp"
#include "native_coverage.hpp"
#include "table_leads.hpp"
#include "table_leads_fixture.hpp"
#include "test_case.hpp"

#include <filesystem>
#include <fstream>

namespace
{
using namespace diffzilla;
using testing::LeadCodeFixture;
using testing::symbol_of;
using test::require;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;

template<class F> void rejects(F&& action, std::string_view expected)
{
    try {
        action();
    } catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(expected) != std::string_view::npos,
                "refused for another reason: " + std::string(error.what()));
        return;
    }
    require(false, "accepted, but this was expected: " + std::string(expected));
}
Project with_lead(Project project, std::uint32_t lead)
{
    symbol_of(project, "select_").lead = lead;
    derive_format_state(project);
    return project;
}

void a_function_lead_needs_no_size_and_no_module()
{
    const auto code = LeadCodeFixture::usual();
    const auto image = code.image();
    for (const auto& project : {with_lead(code.project(image), 12), with_lead(code.owned(image), 12)}) {
        validate_structure(project);
        const auto parsed = parse_pe(image);
        const auto binding = ReferenceBinder(project).bind(Rva{0x100c});
        require(binding && binding->target_id == "select_" && binding->addend == -12, "the table did not bind to its function");
        const auto found = discover_function(project, parsed, Rva{0x1018});
        require(found.tables.size() == 1 && found.tables[0].confirmed && found.tables[0].span.start == Rva{0x100c}
                    && found.tables[0].span.end == 0x1018 && found.tables[0].destinations.size() == 3,
                "discovery did not take the table from the lead");
        require(std::ranges::any_of(found.executable, [](const auto& span) { return span.start == Rva{0x102b}; }),
                "discovery did not follow the slots");
    }
}
void impossible_function_leads_are_refused()
{
    const auto code = LeadCodeFixture::usual();
    const auto image = code.image();
    for (const auto* compiler : {"msvc6", "", "gcc"})
        rejects([&] { validate_structure(with_lead(code.project(image, compiler), 12)); }, "in front of functions");
    rejects([&] { validate_structure(with_lead(code.project(image), 10)); }, "multiple of 4");
    auto shared = with_lead(code.project(image), 12);
    shared.symbols.push_back({"other_", "other_", {}, {}, Rva{0x1018}, SymbolBinding::External, SymbolKind::Function});
    rejects([&] { validate_structure(shared); }, "Several functions");
    auto covered = with_lead(code.project(image), 12);
    symbol_of(covered, "before_").size = 0x18;
    rejects([&] { validate_structure(covered); }, "overlaps before_");
    auto data = with_lead(code.project(image), 12);
    symbol_of(data, "select_").kind = SymbolKind::Data;
    rejects([&] { validate_structure(data); }, "initialized data");
    auto outside = with_lead(code.owned(image), 12);
    outside.contributions[0].rva = Rva{0x1010};
    outside.contributions[0].size -= 0x10;
    symbol_of(outside, "before_").contribution_id.clear();
    rejects([&] { validate_structure(outside); }, "crosses its contribution");
}
void a_function_lead_survives_saving_and_undo()
{
    const auto code = LeadCodeFixture::usual();
    const auto image = code.image();
    const test::TempDir temporary("table-leads");
    const auto root = temporary.path();
    save_project_new(code.project(image), root / "project");
    ProjectEditor editor(load_project_snapshot(root / "project"));
    editor.apply("Set lead", [](Project& draft) {
        symbol_of(draft, "select_").lead = 12;
        derive_format_state(draft);
    });
    require(std::ranges::find(editor.draft().symbols, "select_", &ProjectSymbol::id)->lead == 12, "the edit was lost");
    save_project_new(editor.draft(), root / "saved");
    const auto saved = load_project(root / "saved");
    const auto& symbol = *std::ranges::find(saved.symbols, "select_", &ProjectSymbol::id);
    require(symbol.lead == 12 && !symbol.size && symbol.contribution_id.empty(), "the saved lead differs");
    require(editor.undo() && !std::ranges::find(editor.draft().symbols, "select_", &ProjectSymbol::id)->lead
                && !editor.draft().required_features.contains(symbol_lead_feature),
            "undo did not remove the lead");
    require(editor.redo() && std::ranges::find(editor.draft().symbols, "select_", &ProjectSymbol::id)->lead == 12,
            "redo did not restore the lead");
}
void coverage_counts_the_table_and_the_code()
{
    const auto code = LeadCodeFixture::usual();
    const auto image = code.image();
    const auto parsed = parse_pe(image);
    const auto mapped = [&](const Project& project) {
        const auto sections = native_coverage(project, parsed, ".text");
        require(sections.size() == 1, "one code section");
        return sections[0].bytes[static_cast<std::size_t>(NativeCoverageClass::Symbol)];
    };
    const auto all = mapped(with_lead(code.owned(image), 12));
    // before_ 10, the table 12, select_ 33 and after_ 6. The fill after them is not mapped.
    require(all == 10 + 12 + 33 + 6, "coverage mapped " + std::to_string(all) + " bytes");
}
void an_original_without_a_module_starts_at_its_table()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const test::TempDir temporary("table-leads");
    const auto root = temporary.path();
    save_project_new(with_lead(code.project(bytes), 12), root / "project");
    const auto model = load_project_read_view(root / "project");
    const auto image = parse_pe(bytes);
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto original = d::ownerless_symbol_input(model, image, listing, "select_", *index);
    const auto& input = original->input;
    require(input.lead == 12 && input.address == 0x40100c && input.size == 0x30, "the range does not start at the table");
    require(input.storage_ranges.size() == 1 && !input.storage_ranges[0].offset && input.storage_ranges[0].size == 12,
            "the table is not marked as data");
    // Its last case jumps into before_, so the original alone does not show where it ends.
    require(original->window_pending, "the end of the function is not proven");
    std::size_t slots = 0;
    for (const auto& field : input.references) slots += field.offset < 12;
    require(slots == 3, "the slots are not references");
    const auto before = d::ownerless_symbol_input(model, image, listing, "before_", *index);
    require(before->extent == "discovered" && before->input.size == 10, "the function before took part of the table");
}
void the_listing_reads_the_table_as_data()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto project = with_lead(code.owned(bytes), 12);
    Listing listing(project, &image);
    std::size_t in_table = 0, instructions = 0;
    for (const auto& row : listing.page(Rva{LeadCodeFixture::text}).rows) {
        const auto offset = row.start.value - LeadCodeFixture::text;
        if (row.kind == ListingRowKind::Instruction) ++instructions;
        if (offset < 0x0c || offset >= 0x18) continue;
        require(row.kind != ListingRowKind::Instruction, "the table reads as code");
        ++in_table;
    }
    require(in_table && instructions, "the listing shows no table or no code");
}
// The comparison of a package's function with an object, as the command line and reports do it.
d::Result package_result(const d::Package& package, std::string_view function, const LeadCodeFixture& yours, const PeImage& image)
{
    const auto unit = package.units()[0].id;
    const auto& symbol = package.select(unit, function);
    const auto object = d::parse_coff(yours.object(), d::object_limits(package.identity().compiler));
    auto target = package.input(symbol);
    auto base = package.read_base(symbol, object, package.select_base_pair(symbol, object).index);
    package.apply_compiler_rules(symbol, target, base, object, &image);
    d::CompareOptions options;
    options.toolchain = package.identity().compiler;
    return d::compare(target, base, options);
}
void a_function_with_a_table_is_exported_and_read_back()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("table-leads");
    auto project = with_lead(code.owned(bytes), 12);
    save_project_new(project, temporary.path() / "bare");
    rejects([&] { export_module(load_project_snapshot(temporary.path() / "bare"), image, "m", temporary.path() / "bare-module"); },
            "belongs to the jump tables in front of select_ and has no accepted relocation");
    const auto blocked = export_project(load_project_snapshot(temporary.path() / "bare"), image, temporary.path() / "bare-package");
    require(blocked.units.size() == 1 && blocked.units[0].status == ExportStatus::Blocked
                && std::ranges::any_of(blocked.units[0].diagnostics, [](const auto& row) { return row.message.find("no accepted relocation") != std::string::npos; }),
            "the module was exported, or the report does not say why not");

    // A directory that lists no address shows no more than a missing one.
    const auto unlisted = code.image_without_addresses();
    save_project_new(with_lead(code.owned(unlisted), 12), temporary.path() / "unlisted");
    rejects([&] { export_module(load_project_snapshot(temporary.path() / "unlisted"), parse_pe(unlisted), "m", temporary.path() / "unlisted-module"); },
            "the original has no relocations that show which addresses belong to them");

    project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
    derive_format_state(project);
    (void)scan_references(project, image, {"m"});
    save_project_new(project, temporary.path() / "project");
    const auto summary = export_project(load_project_snapshot(temporary.path() / "project"), image, temporary.path() / "package");
    require(summary.units.size() == 1 && summary.units[0].status == ExportStatus::Exported, "the module was not exported");
    const auto package = d::load_package(temporary.path() / "package");
    require(package.identity().compiler == "watcom10.6", "the package does not say its compiler");
    const auto input = package.input(package.select(package.units()[0].id, "select_"));
    require(input.lead == 12 && input.storage_ranges.size() == 1 && input.storage_ranges[0].size == 12 && input.diagnostics.empty(),
            "the package does not give select_ its table");
    require(std::ranges::equal(input.bytes, image.read(Rva{LeadCodeFixture::text + 0x0c}, input.bytes.size())), "the package's bytes are not the original's");

    const auto same = package_result(package, "select_", code, image);
    require(same.complete && same.strict_percent == 100, "select_ does not match itself");
    const auto other = package_result(package, "select_", LeadCodeFixture::usual({1, 0, 2}), image);
    require(other.strict_percent < 100, "two slots in another order match");
}
void a_package_gives_its_compiler_for_watcom_only()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("table-leads");
    const auto manifest_of = [&](const fs::path& package) {
        std::ifstream stream(package / "export.toml", std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(stream), {});
    };
    auto project = code.owned(bytes);
    save_project_new(project, temporary.path() / "watcom");
    export_project(load_project_snapshot(temporary.path() / "watcom"), image, temporary.path() / "watcom-package");
    require(manifest_of(temporary.path() / "watcom-package").find("compiler = \"watcom10.6\"\n") != std::string::npos, "no compiler in the package");
    project.toolchain = "msvc6";
    derive_format_state(project);
    save_project_new(project, temporary.path() / "msvc");
    export_project(load_project_snapshot(temporary.path() / "msvc"), image, temporary.path() / "msvc-package");
    require(manifest_of(temporary.path() / "msvc-package").find("compiler") == std::string::npos, "a Microsoft project's package has the key");
    require(d::load_package(temporary.path() / "msvc-package").identity().compiler.empty(), "a compiler from nowhere");
}
// Compares one function of an original with a names list only against an object, as the symbol comparison does.
struct Compared {
    d::NoModuleInputs inputs;
    d::Result result;
    bool identical() const { return result.complete && result.strict_percent == 100 && inputs.original.size == inputs.yours.size; }
};
Compared compared(const LeadCodeFixture& original, const LeadCodeFixture& yours, std::string_view function, std::uint32_t lead = 12)
{
    const auto bytes = original.image();
    const test::TempDir temporary("table-leads");
    save_project_new(with_lead(original.project(bytes), lead), temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const auto image = parse_pe(bytes);
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto object = d::parse_coff(yours.object(), d::object_limits(model.toolchain()));
    auto inputs = d::no_module_inputs(model, image, listing, *index, function, object, d::find_definition(object, function).value());
    auto result = d::compare(inputs.original, inputs.yours, d::configured_options(model.diff_configuration()));
    return {std::move(inputs), std::move(result)};
}

void an_object_gives_each_table_to_its_function()
{
    const auto bytes = LeadCodeFixture::usual().object();
    const auto object = d::parse_coff(bytes, d::object_limits("watcom10.6"));
    const auto index = [&](std::string_view name) { return d::find_definition(object, name).value(); };
    const auto before = d::read_rebuilt_symbol(object, index("before_")), select = d::read_rebuilt_symbol(object, index("select_"));
    require(before.size == 0x0c && !before.lead && before.storage_ranges.empty(), "before_ does not end at the table");
    require(select.address == 0x0c && select.lead == 12 && select.size == 0x30, "select_ does not start at its table");
    require(select.storage_ranges.size() == 1 && !select.storage_ranges[0].offset && select.storage_ranges[0].size == 12,
            "the table is not marked as data");
    // The jump's address field: the object says before_+12.
    const auto jump = std::ranges::find(select.references, 12u + 9u, &d::Reference::offset);
    require(jump != select.references.end() && jump->target_name == "select_" && jump->addend == -12 && jump->local_target_offset == 0u,
            "the jump does not refer to the table of its function");
    // The jump into before_ has no fixup.
    const auto branch = std::ranges::find(select.references, "before_", &d::Reference::target_name);
    require(branch != select.references.end() && branch->type == 20 && branch->assembled_branch, "the jump into before_ has no name");
    require(object.comparison_identity() != object.sha256(), "a cached comparison would not see the tables");
}
void a_microsoft_project_reads_the_same_object_as_before()
{
    const auto bytes = LeadCodeFixture::usual().object();
    const auto object = d::parse_coff(bytes, d::object_limits("msvc6")), plain = d::parse_coff(bytes);
    require(object.comparison_identity() == object.sha256() && object.table_leads(0).empty(), "tables were read by Watcom's rules");
    for (const auto* name : {"before_", "select_", "after_"}) {
        const auto index = d::find_definition(object, name).value();
        const auto left = d::read_rebuilt_symbol(object, index), right = d::read_rebuilt_symbol(plain, index);
        require(!left.lead && left.size == right.size && left.address == right.address && left.references.size() == right.references.size()
                    && left.annotations == right.annotations && left.diagnostics == right.diagnostics,
                "a symbol reads differently");
    }
    require(d::read_rebuilt_symbol(object, d::find_definition(object, "before_").value()).size == 0x18, "before_ ends at the next name");
    const auto again = d::object_for(object, "watcom10.6");
    require(again.table_leads(0).leads.size() == 1 && d::object_for(again, "msvc6").table_leads(0).empty(),
            "the object was not read again for the other compiler");
}
void functions_with_tables_match_and_changed_tables_do_not()
{
    const auto original = LeadCodeFixture::usual();
    const auto same = compared(original, original, "select_");
    require(same.identical() && same.inputs.original.lead == 12 && same.inputs.yours.lead == 12, "the same code does not match");
    const auto before = compared(original, original, "before_");
    require(before.inputs.original.size == 10 && before.inputs.yours.size == 10, "a table or fill is in the function before it");

    const auto differs = [&](const LeadCodeFixture& yours, std::uint32_t lead, std::size_t rows, std::string_view what) {
        const auto value = compared(original, yours, "select_", lead);
        const auto changed = std::ranges::count_if(value.result.rows, [](const d::Row& row) { return row.change != d::Change::Equal; });
        require(!value.identical() && value.result.strict_percent < 100, std::string(what) + ": reads as identical");
        require(static_cast<std::size_t>(changed) == rows, std::string(what) + ": " + std::to_string(changed) + " rows differ");
    };
    differs(LeadCodeFixture::usual({0, 1}), 12, 1, "a slot removed");
    differs(LeadCodeFixture::usual({0, 1, 2, 2}), 12, 1, "a slot added");
    differs(LeadCodeFixture::usual({1, 0, 2}), 12, 2, "two slots swapped");
    // One slot is missing in the original's range, and the jump leads in front of it.
    differs(original, 8, 4, "a lead 4 bytes short");
}
void a_table_that_is_not_proven_leaves_the_comparison_incomplete()
{
    const auto gap = d::parse_coff(LeadCodeFixture::usual({0, 1, 2}, {0, 0, 0, 0}).object(), d::object_limits("watcom10.6"));
    require(gap.table_leads(0).leads.empty() && gap.table_leads(0).unproven.size() == 1, "a table with a gap was proven");
    for (const auto* name : {"before_", "select_"}) {
        const auto input = d::read_rebuilt_symbol(gap, d::find_definition(gap, name).value());
        require(!input.diagnostics.empty() && input.diagnostics[0].find("not proven to belong") != std::string::npos,
                std::string(name) + " does not say that its end is uncertain");
    }
    const auto after = d::read_rebuilt_symbol(gap, d::find_definition(gap, "after_").value());
    require(after.diagnostics.empty(), "a function that has no part in it is uncertain too");

    // The same table in a COMDAT, whose tables no sample shows.
    const auto usual = LeadCodeFixture::usual();
    std::vector<detail::CodeAddress> addresses;
    for (const auto& [field, target] : usual.fields)
        addresses.push_back({field, false, target < LeadCodeFixture::data ? std::optional(target - LeadCodeFixture::text) : std::nullopt});
    std::vector<std::uint32_t> names;
    for (const auto& [name, offset] : usual.functions) names.push_back(offset);
    require(detail::prove_table_leads({usual.bytes, addresses, names, names}).leads.size() == 1, "the table is not proven");
    const auto comdat = detail::prove_table_leads({usual.bytes, addresses, names, names, true});
    require(comdat.leads.empty() && comdat.unproven.size() == 1 && comdat.unproven[0].reason.find("COMDAT") != std::string::npos,
            "a table in a COMDAT is not refused by name");
}
void fill_that_aligns_the_entry_belongs_to_the_table()
{
    // lea eax,[eax+0] with a 32-bit distance, in front of an entry at 0x20 or, one slot later, at 0x24.
    const std::vector<unsigned> fill{0x8d, 0x44, 0x20, 0x00};
    const auto code = LeadCodeFixture::usual({0, 1, 2, 2}, fill);
    const auto object = d::parse_coff(code.object(), d::object_limits("watcom10.6"));
    require(object.table_leads(0).leads.size() == 1 && object.table_leads(0).leads[0].size == 20 && object.table_leads(0).unproven.empty(),
            "the fill is not part of the lead");
    require(compared(code, code, "select_", 20).identical(), "the same code does not match");
    require(!compared(code, LeadCodeFixture::usual({0, 1, 2, 1}, fill), "select_", 20).identical(), "another slot matches");
    for (const auto& [slots, gap, what] : {std::tuple{std::vector<unsigned>{0, 1, 2, 2, 2}, fill, "an entry that is not aligned"},
                                           std::tuple{std::vector<unsigned>{0, 1, 2, 2}, std::vector<unsigned>{0x90, 0x90, 0x90, 0x40}, "something other than fill"},
                                           std::tuple{std::vector<unsigned>{0, 1, 2, 2}, std::vector<unsigned>(20, 0x90), "more than 15 bytes"}}) {
        const auto other = d::parse_coff(LeadCodeFixture::usual(slots, gap).object(), d::object_limits("watcom10.6"));
        require(other.table_leads(0).leads.empty() && other.table_leads(0).unproven.size() == 1, std::string(what) + " is accepted");
    }
}
void a_table_between_the_code_of_a_function_needs_no_lead()
{
    const auto code = LeadCodeFixture::inside();
    const auto object = d::parse_coff(code.object(), d::object_limits("watcom10.6"));
    require(object.table_leads(0).empty(), "the table is a lead or not proven");
    const auto input = d::read_rebuilt_symbol(object, d::find_definition(object, "select_").value());
    require(input.diagnostics.empty() && !input.lead
                && std::ranges::any_of(input.storage_ranges, [](const auto& range) {
                       return range.offset == 8 && range.size == 12 && range.kind == d::StorageRangeKind::Data; }),
            "the table is not data of the function");
    require(compared(code, code, "select_", 0).identical(), "the same code does not match");
    const auto other = compared(code, LeadCodeFixture::inside({0x1e, 0x2a, 0x24}), "select_", 0);
    require(!other.identical() && std::ranges::count_if(other.result.rows, [](const d::Row& row) { return row.change != d::Change::Equal; }) == 2,
            "two swapped slots do not differ by two rows");

    // An inline function has the same table in its COMDAT.
    std::vector<detail::CodeAddress> addresses;
    for (const auto& [field, target] : code.fields) addresses.push_back({field, false, target - LeadCodeFixture::text});
    const std::vector<std::uint32_t> names{0};
    require(detail::prove_table_leads({std::span(code.bytes).first(0x30), addresses, names, names, true}).empty(), "the table is not proven in a COMDAT");

    // A slot that leads out of the function: the table is not proven, and the reason is not about the next function.
    const auto broken = d::parse_coff(LeadCodeFixture::inside({0x1e, 0x24, 0x30}).object(), d::object_limits("watcom10.6"));
    require(broken.table_leads(0).unproven.size() == 1 && broken.table_leads(0).unproven[0].reason.find("comes after the code") != std::string::npos,
            "a table with a slot out of the function is accepted");
}
void one_limit_covers_all_functions_of_a_section()
{
    // Functions that all run into the same long code.
    LeadCodeFixture f;
    std::vector<std::uint32_t> names;
    constexpr std::uint32_t functions = 300, shared = 50000;
    const auto end = functions * 16;
    std::vector<detail::CodeAddress> addresses;
    for (std::uint32_t n = 0; n < functions; ++n) {
        const auto table = n * 16;
        addresses.push_back({table, false, table + 4});
        f.code({0, 0, 0, 0});
        names.push_back(f.size());
        const auto distance = end - (table + 9);
        f.code({0xe9, distance & 255, distance >> 8 & 255, distance >> 16, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90});
    }
    f.bytes.resize(f.bytes.size() + shared, std::byte{0x90});
    // The last jump through a table of each function is behind the shared code.
    for (std::uint32_t n = 0; n < functions; ++n) {
        f.code({0x2e, 0xff, 0x24, 0x85, 0, 0, 0, 0});
        addresses.push_back({f.size() - 4, false, n * 16});
    }
    const auto result = detail::prove_table_leads({f.bytes, addresses, names, names});
    require(result.steps < 2000000, "the proof took " + std::to_string(result.steps) + " steps");
    require(std::ranges::any_of(result.unproven, [](const auto& table) { return table.reason.find("too large") != std::string::npos; }),
            "no table has the limit as its reason");

    // One table whose slots all lead to jumps through it.
    LeadCodeFixture g;
    addresses.clear();
    constexpr std::uint32_t slots = 20000;
    for (std::uint32_t n = 0; n < slots; ++n) addresses.push_back({4 * n, false, 4 * slots + 8 * n});
    g.bytes.resize(4 * slots);
    for (std::uint32_t n = 0; n < slots; ++n) {
        g.code({0x2e, 0xff, 0x24, 0x85, 0, 0, 0, 0});
        addresses.push_back({g.size() - 4, false, 0});
    }
    names = {4 * slots};
    const auto once = detail::prove_table_leads({g.bytes, addresses, names, names});
    require(once.leads.size() == 1 && once.steps <= 4 * slots, "the table was read again for each jump: " + std::to_string(once.steps));
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_function_lead_needs_no_size_and_no_module", a_function_lead_needs_no_size_and_no_module},
        {"impossible_function_leads_are_refused", impossible_function_leads_are_refused},
        {"a_function_lead_survives_saving_and_undo", a_function_lead_survives_saving_and_undo},
        {"coverage_counts_the_table_and_the_code", coverage_counts_the_table_and_the_code},
        {"a_function_with_a_table_is_exported_and_read_back", a_function_with_a_table_is_exported_and_read_back},
        {"a_package_gives_its_compiler_for_watcom_only", a_package_gives_its_compiler_for_watcom_only},
        {"the_listing_reads_the_table_as_data", the_listing_reads_the_table_as_data},
        {"an_original_without_a_module_starts_at_its_table", an_original_without_a_module_starts_at_its_table},
        {"an_object_gives_each_table_to_its_function", an_object_gives_each_table_to_its_function},
        {"a_microsoft_project_reads_the_same_object_as_before", a_microsoft_project_reads_the_same_object_as_before},
        {"functions_with_tables_match_and_changed_tables_do_not", functions_with_tables_match_and_changed_tables_do_not},
        {"a_table_that_is_not_proven_leaves_the_comparison_incomplete", a_table_that_is_not_proven_leaves_the_comparison_incomplete},
        {"a_table_between_the_code_of_a_function_needs_no_lead", a_table_between_the_code_of_a_function_needs_no_lead},
        {"fill_that_aligns_the_entry_belongs_to_the_table", fill_that_aligns_the_entry_belongs_to_the_table},
        {"one_limit_covers_all_functions_of_a_section", one_limit_covers_all_functions_of_a_section},
    });
}
