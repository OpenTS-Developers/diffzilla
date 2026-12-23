// Jump tables that Watcom puts in front of functions: leads of functions, and the proof of a table.
#include "diffzilla/discovery.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/image.hpp"
#include "diff_project.hpp"
#include "named_index.hpp"
#include "native_coverage.hpp"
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
    // before_ 7, the table 12, select_ 33 and after_ 6. The fill after them is not mapped.
    require(all == 7 + 12 + 33 + 6, "coverage mapped " + std::to_string(all) + " bytes");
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
    require(before->extent == "discovered" && before->input.size == 7, "the function before took part of the table");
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
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"a_function_lead_needs_no_size_and_no_module", a_function_lead_needs_no_size_and_no_module},
        {"impossible_function_leads_are_refused", impossible_function_leads_are_refused},
        {"a_function_lead_survives_saving_and_undo", a_function_lead_survives_saving_and_undo},
        {"coverage_counts_the_table_and_the_code", coverage_counts_the_table_and_the_code},
        {"a_package_gives_the_same_range_and_lead", a_package_gives_the_same_range_and_lead},
        {"an_original_without_a_module_starts_at_its_table", an_original_without_a_module_starts_at_its_table},
    });
}
