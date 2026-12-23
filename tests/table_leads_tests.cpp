// Jump tables that Watcom puts in front of functions: leads of functions, and the proof of a table.
#include "diffzilla/discovery.hpp"
#include "diffzilla/diff_package.hpp"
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
void a_package_gives_the_same_range_and_lead()
{
    auto code = LeadCodeFixture::usual();
    code.fields.erase(1); // The address in before_ leads to data that this mapping does not have.
    const auto bytes = code.image();
    auto project = with_lead(code.owned(bytes), 12);
    const ReferenceBinder binder(project);
    for (const auto& [field, target] : code.fields) {
        const auto binding = binder.bind(Rva{target});
        require(binding.has_value(), "every address here leads to a function");
        project.references.push_back({"r-" + std::to_string(field), "c", Rva{LeadCodeFixture::text + field}, RelocationKind::Dir32,
                                      binding->target_id, binding->addend, Rva{target}, ReferenceState::Accepted});
    }
    const test::TempDir temporary("table-leads");
    const auto root = temporary.path();
    save_project_new(project, root / "project");
    const auto image = parse_pe(bytes);
    const auto summary = export_project(load_project_snapshot(root / "project"), image, root / "package");
    require(summary.units.size() == 1 && summary.units[0].status == ExportStatus::Exported, "the module was not exported: " + (summary.units[0].diagnostics.empty() ? "" : summary.units[0].diagnostics[0].message));
    const auto package = d::load_package(root / "package");
    const auto symbol = std::ranges::find(package.symbols(), "select_", &d::PackageSymbol::id);
    require(symbol != package.symbols().end() && symbol->lead == 12, "the package lost the lead");
    const auto model = load_project_read_view(root / "project");
    const auto left = d::project_symbol_input(model, image, Listing(model, &image), "select_");
    const auto right = package.input(*symbol);
    require(left.lead == 12 && right.lead == 12 && left.address == right.address && left.bytes == right.bytes
                && left.storage_ranges.size() == 1 && right.storage_ranges.size() == 1 && right.storage_ranges[0].size == 12 && left.references.size() == right.references.size(),
            "the package gives another range than the mapping");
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
    // The jump leads in front of the range now, so the rest of the table reads as single bytes.
    differs(original, 8, 9, "a lead 4 bytes short");
}
void a_table_that_is_not_proven_leaves_the_comparison_incomplete()
{
    const auto gap = d::parse_coff(LeadCodeFixture::usual({0, 1, 2}, 4).object(), d::object_limits("watcom10.6"));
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
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_function_lead_needs_no_size_and_no_module", a_function_lead_needs_no_size_and_no_module},
        {"impossible_function_leads_are_refused", impossible_function_leads_are_refused},
        {"a_function_lead_survives_saving_and_undo", a_function_lead_survives_saving_and_undo},
        {"coverage_counts_the_table_and_the_code", coverage_counts_the_table_and_the_code},
        {"a_package_gives_the_same_range_and_lead", a_package_gives_the_same_range_and_lead},
        {"the_listing_reads_the_table_as_data", the_listing_reads_the_table_as_data},
        {"an_original_without_a_module_starts_at_its_table", an_original_without_a_module_starts_at_its_table},
        {"an_object_gives_each_table_to_its_function", an_object_gives_each_table_to_its_function},
        {"a_microsoft_project_reads_the_same_object_as_before", a_microsoft_project_reads_the_same_object_as_before},
        {"functions_with_tables_match_and_changed_tables_do_not", functions_with_tables_match_and_changed_tables_do_not},
        {"a_table_that_is_not_proven_leaves_the_comparison_incomplete", a_table_that_is_not_proven_leaves_the_comparison_incomplete},
    });
}
