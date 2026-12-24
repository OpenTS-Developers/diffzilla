// Jump tables in front of functions in an original: the proof, the proposals, and what a comparison says without them.
#include "diffzilla/changes.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/names_list.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/scan.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_report_project.hpp"
#include "create_module.hpp"
#include "diff_locate.hpp"
#include "diff_object_names.hpp"
#include "image_table_leads.hpp"
#include "named_index.hpp"
#include "rpc_codec.hpp"
#include "symbol_leads_preview.hpp"
#include "table_leads_fixture.hpp"
#include "test_case.hpp"

#include <format>
#include <fstream>
#include <map>

using namespace diffzilla;
using testing::LeadCodeFixture;
using testing::symbol_of;
namespace d = diffzilla::diff;
using test::require;
using Json = nlohmann::json;

namespace
{
detail::TableLeads leads_of(const LeadCodeFixture& code, bool relocations = true)
{
    std::vector<detail::ImageStart> starts;
    for (const auto& [name, offset] : code.functions) starts.push_back({LeadCodeFixture::text + offset, true});
    return detail::image_table_leads(parse_pe(code.image(relocations)), starts);
}
void only(const detail::TableLeads& found, std::uint32_t entry, std::uint32_t size, std::string_view what)
{
    require(found.unproven.empty() && found.leads.size() == 1 && found.leads[0].entry == LeadCodeFixture::text + entry && found.leads[0].size == size,
            std::string(what) + ": not the one lead that was expected");
}
void unknown(const detail::TableLeads& found, std::string_view reason, std::string_view what)
{
    require(found.leads.empty() && found.unproven.size() == 1, std::string(what) + ": not one table without proof");
    require(found.unproven[0].reason.find(reason) != std::string::npos, std::string(what) + ": " + found.unproven[0].reason);
}

void a_table_is_proven_from_the_entry_of_its_function()
{
    only(leads_of(LeadCodeFixture::usual()), 0x18, 12, "a table in front of its function");

    // The jump is after another name, so the last name before the jump is not the owner.
    auto between = LeadCodeFixture::usual();
    between.functions["middle_"] = 0x18 + 5;
    only(leads_of(between), 0x18, 12, "a name between the entry and the jump");

    // The index is multiplied by 4 first.
    LeadCodeFixture plain;
    plain.name("before_"); plain.code({0xc3, 0x8d, 0x40, 0x00});
    plain.address_of(0x13); plain.address_of(0x14);
    plain.name("plain_"); plain.code({0x2e, 0xff, 0xa0}); plain.address_of(4); plain.code({0xc3, 0xc3});
    only(leads_of(plain), 0x0c, 8, "an index that is already multiplied");
}
void two_tables_of_one_function_are_one_lead()
{
    LeadCodeFixture code;
    code.name("before_"); code.code({0xc3, 0x8d, 0x40, 0x00});
    code.address_of(0x22); code.address_of(0x23); // The first table.
    code.address_of(0x22);                        // The second table.
    code.name("both_");                           // At 0x10: `jc` over the first jump to the second.
    code.code({0x72, 0x08, 0x2e, 0xff, 0x24, 0x8d}); code.address_of(4);
    code.code({0x2e, 0xff, 0x24, 0x85}); code.address_of(0x0c);
    code.code({0xc3, 0xc3});
    only(leads_of(code), 0x10, 12, "two tables");

    // The first table is used by another function now, so it is not part of the lead.
    LeadCodeFixture foreign;
    foreign.name("before_"); foreign.code({0xc3, 0x8d, 0x40, 0x00});
    foreign.address_of(0x18); foreign.address_of(0x19);
    foreign.address_of(0x18);
    foreign.name("own_"); foreign.code({0x2e, 0xff, 0x24, 0x8d}); foreign.address_of(0x0c); foreign.code({0xc3, 0xc3, 0x90, 0x90});
    foreign.name("other_"); foreign.code({0x2e, 0xff, 0x24, 0x85}); foreign.address_of(4);
    const auto found = leads_of(foreign);
    require(found.leads.size() == 1 && found.leads[0].entry == LeadCodeFixture::text + 0x10 && found.leads[0].size == 4
                && found.unproven.size() == 1 && found.unproven[0].table == LeadCodeFixture::text + 4,
            "a table of another function was taken into the lead");
}
void other_places_are_not_leads()
{
    // Assembler code with the table inside the function, and no `cs:`.
    LeadCodeFixture inside;
    inside.name("inside_"); inside.code({0xff, 0x24, 0x85}); inside.address_of(8); inside.code({0x90});
    inside.address_of(0x10); inside.address_of(0x11); inside.code({0xc3, 0xc3});
    inside.name("after_"); inside.code({0xc3});
    require(leads_of(inside).empty(), "a table inside a function is a lead");

    only(leads_of(LeadCodeFixture::usual({0, 1, 2, 2}, {0x8d, 0x44, 0x20, 0x00})), 0x20, 20, "a table and the fill that aligns the entry");
    require(leads_of(LeadCodeFixture::inside()).empty(), "a table between the code of a function is a lead or not proven");

    // The address in `jmp cs:[...]` right before an entry is code, not a table with one slot.
    LeadCodeFixture ends;
    ends.name("before_"); ends.code({0xc3, 0x8d, 0x40, 0x00}); ends.address_of(0x10);
    ends.name("jumps_"); ends.code({0x2e, 0xff, 0x24, 0x85}); ends.address_of(4);
    ends.name("next_"); ends.code({0xc3});
    only(leads_of(ends), 8, 4, "the address field of a jump that ends at an entry");
}
void tables_without_proof_say_why()
{
    unknown(leads_of(LeadCodeFixture::usual({0, 1, 2}, {0, 0, 0, 0})), "do not run up to the function", "a gap");

    auto wrong_slot = LeadCodeFixture::usual();
    wrong_slot.point(0x10, 0x18 + 14); // Into the middle of `mov eax, 5`.
    unknown(leads_of(wrong_slot), "does not lead to an instruction", "a slot into an instruction");

    auto labelled = LeadCodeFixture::usual();
    labelled.functions["label_"] = 0x0c;
    unknown(leads_of(labelled), "a symbol is on the table", "a name on the table");

    auto shared = LeadCodeFixture::usual();
    shared.functions["twin_"] = shared.functions["select_"];
    unknown(leads_of(shared), "several functions", "two functions at the entry");

    // `repne scas` over something in front of the table, and an index that does not come from it.
    LeadCodeFixture values;
    values.name("before_"); values.code({0xc3, 0x8d, 0x40, 0x00, 'a', 'b', 'c', 'd'});
    values.address_of(0x1f); values.address_of(0x20);
    values.name("search_"); values.code({0xbf}); values.address_of(4); values.code({0xf2, 0xae, 0x2e, 0xff, 0x24, 0x85}); values.address_of(8);
    values.code({0xc3, 0xc3});
    unknown(leads_of(values), "not proven to be its list of values", "something in front of the table");
    // The same code without a search in front of the table, as in a function that also calls strlen.
    values.point(0x11, 0x1f);
    only(leads_of(values), 0x10, 8, "repne scas over something else");

    unknown(leads_of(LeadCodeFixture::usual(), false), "no relocations", "an original without relocations");
    for (const unsigned width : {1u, 2u, 4u})
        unknown(leads_of(LeadCodeFixture::searching(width, {1, 2, 3}), false), "no relocations", "a search in an original without relocations");
}
std::vector<std::string> problems(Project, const LeadCodeFixture&, std::string_view function);
void a_list_of_values_is_in_the_lead_that_is_recorded()
{
    for (const unsigned width : {1u, 2u, 4u}) {
        const auto code = LeadCodeFixture::searching(width, {5, 9, 7, 11, 30});
        const auto entry = code.functions.at("select_"), size = 5 * width + 24;
        const auto bytes = code.image();
        const auto image = parse_pe(bytes);
        only(leads_of(code), entry, size, "a list of values");
        const auto plan = detail::preview_symbol_leads(code.project(bytes), image);
        require(plan["rows"].size() == 1 && plan["unproven_tables"].empty() && plan["rows"][0]["operations"][0]["lead"] == size
                    && plan["rows"][0]["witness"]["value_lists"] == Json::array({{{"start", 0x1001}, {"end", 0x1001 + 5 * width}}}),
                "symbol-leads does not offer the list: " + plan.dump());
        auto empty = code.project(bytes);
        empty.symbols.clear();
        const auto file = parse_names_list("0x401000,before_\n0x" + std::format("{:x}", 0x401000 + entry) + ",select_\n");
        const auto names = plan_names_list(empty, image, file, "names.csv");
        require(names.leads.size() == 1 && names.leads[0].lead == size, "the names list records another lead");
        // What a mapping without the lead says, and one with an earlier build's idea of it.
        auto project = code.project(bytes);
        const auto missing = problems(project, code, "select_");
        require(missing.size() == 1 && missing[0].find("Record them with symbol-leads") != std::string::npos, "a comparison without the lead is complete");
        symbol_of(project, "select_").lead = 24;
        require(problems(project, code, "select_").size() == 1, "a lead without the list is accepted");
        symbol_of(project, "select_").lead = size;
        require(problems(project, code, "select_").empty(), "the recorded lead is a problem");
    }
}
void create_module_gives_a_function_its_list_of_values()
{
    for (const unsigned width : {1u, 2u, 4u}) {
        const auto code = LeadCodeFixture::searching(width, {5, 9, 7, 11, 30});
        const auto bytes = code.image();
        const auto image = parse_pe(bytes);
        const test::TempDir temporary("image-leads");
        const auto objects = temporary.path() / "objects";
        std::filesystem::create_directories(objects);
        const auto object = code.object();
        std::ofstream(objects / "yours.obj", std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
        auto project = code.project(bytes);
        symbol_of(project, "select_").lead = 5 * width + 24;
        derive_format_state(project);
        save_project_new(project, temporary.path() / "project");
        ProjectEditor editor(load_project_snapshot(temporary.path() / "project"));
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.capture_create_module = true;
        const auto view = [&] { return ProjectReadView::retain(editor.retain_revision()); };
        const auto before = d::image_mode_report(view(), image, options);
        require(d::apply_create_module(editor, image, d::plan_create_module(view(), image, before.inputs)), "nothing was created");
        const auto& select = symbol_of(const_cast<Project&>(editor.draft()), "select_");
        const auto& owner = *std::ranges::find(editor.draft().contributions, select.contribution_id, &Contribution::id);
        require(owner.rva.value <= 0x1001 && select.lead == 5 * width + 24, "the allocation leaves out the list");
        // The slots, and the start of the list in `mov edi`.
        for (const auto& [field, target] : code.fields)
            require(std::ranges::any_of(editor.draft().references, [&](const auto& r) { return r.source.value == LeadCodeFixture::text + field && r.target_id == "select_"; }),
                    std::to_string(width) + " bytes: the address at " + std::to_string(field) + " has no relocation");
        for (const auto& finding : check_project(editor.draft(), {}, &image))
            require(false, "Check has a finding after Create module: " + finding.message);
        const auto after = Json::parse(d::image_mode_report(view(), image, options).json);
        for (const auto& row : after["symbols"])
            if (row["name"] == "select_") require(row["strict_percent"] == 100 && row["diagnostics"].empty(), std::to_string(width) + " bytes: " + row.dump());
    }
}

struct Mapping {
    std::vector<std::byte> bytes;
    PeImage image;
    Project project;
};
// An owned module whose references are stored before anything knows about the lead.
Mapping mapping()
{
    auto code = LeadCodeFixture::usual();
    code.fields.erase(1); // The address in before_ leads to data that this mapping does not have.
    auto bytes = code.image();
    auto project = code.owned(bytes);
    const ReferenceBinder binder(project);
    for (const auto& [field, target] : code.fields) {
        const auto binding = binder.bind(Rva{target}).value();
        project.references.push_back({"r-" + std::to_string(field), "c", Rva{LeadCodeFixture::text + field}, RelocationKind::Dir32,
                                      binding.target_id, binding.addend, Rva{target}, ReferenceState::Accepted});
    }
    auto image = parse_pe(bytes);
    return {std::move(bytes), std::move(image), std::move(project)};
}
const ProjectReference& reference(const Project& project, std::string_view id)
{
    return *std::ranges::find(project.references, id, &ProjectReference::id);
}
void symbol_leads_proposes_the_lead_and_moves_references_to_the_function()
{
    const auto m = mapping();
    require(reference(m.project, "r-33").target_id == "before_" && reference(m.project, "r-33").addend == 12, "the fixture changed");
    const test::TempDir temporary("image-leads");
    save_project_new(m.project, temporary.path() / "project");
    ProjectEditor editor(load_project_snapshot(temporary.path() / "project"));
    auto plan = detail::preview_symbol_leads(editor.draft(), m.image);
    require(plan["rows"].size() == 1 && plan["unproven_tables"].empty(), "not one row");
    const auto& row = plan["rows"][0];
    require(row["symbol_id"] == "select_" && row["start"] == 0x100c && row["blocked"].is_null() && row["operations"].size() == 2
                && row["operations"][1] == Json({{"op", "rebind"}, {"id", "r-33"}, {"to", "select_"}}),
            "the row is " + row.dump());
    plan["selected"] = plan["rows"];
    const auto operations = rpc::decode_operation_batch(detail::verify_symbol_leads_plan(editor.draft(), m.image, plan), m.project.image);
    apply_operations(editor, operations, "Record symbol leads", editor.draft().digest, &m.image);
    require(symbol_of(const_cast<Project&>(editor.draft()), "select_").lead == 12, "the lead was not recorded");
    require(reference(editor.draft(), "r-33").target_id == "select_" && reference(editor.draft(), "r-33").addend == -12,
            "the reference still leads to the function before");
    const auto again = detail::preview_symbol_leads(editor.draft(), m.image);
    require(again["rows"].empty() && again["already_recorded"] == 1, "a recorded lead is proposed again");
    editor.undo();
    require(!symbol_of(const_cast<Project&>(editor.draft()), "select_").lead && reference(editor.draft(), "r-33").target_id == "before_",
            "one undo does not take both back");
}
void symbol_leads_says_what_is_in_the_way()
{
    const auto blocked = [](const Project& project, const PeImage& image) {
        const auto plan = detail::preview_symbol_leads(project, image);
        require(plan["rows"].size() == 1 && plan["rows"][0]["operations"].empty(), "not one blocked row");
        return plan["rows"][0];
    };
    auto m = mapping();
    symbol_of(m.project, "before_").size = 0x18;
    auto row = blocked(m.project, m.image);
    require(row["blocked"] == "overlap" && row["conflict"]["id"] == "before_" && row["conflict"]["start"] == 0x100c, "the size of before_: " + row.dump());
    m = mapping();
    symbol_of(m.project, "select_").lead = 8;
    derive_format_state(m.project);
    require(blocked(m.project, m.image)["blocked"] == "different-lead", "another lead");

    auto microsoft = mapping();
    microsoft.project.toolchain = "msvc6";
    const auto plan = detail::preview_symbol_leads(microsoft.project, microsoft.image);
    require(plan["rows"].empty() && !plan.contains("unproven_tables"), "a Microsoft project got Watcom's rules");
}
void a_names_list_records_the_leads_in_the_same_change()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto file = parse_names_list("0x401000,before_\n0x401018,select_\n0x40103c,after_\n");
    auto project = code.project(bytes);
    project.symbols.clear();
    auto plan = plan_names_list(project, image, file, "names.csv");
    require(plan.counts.added == 3 && plan.counts.leads == 1 && plan.leads.size() == 1 && plan.leads[0].name == "select_"
                && plan.leads[0].lead == 12 && plan.leads[0].address == 0x401018, "the plan has no lead for select_");
    require(names_list_report(plan).find("select_  12 bytes") != std::string::npos, "the report does not show the lead");
    plan.confirmed = true;
    const test::TempDir temporary("image-leads");
    save_project_new(project, temporary.path() / "project");
    ProjectEditor editor(load_project_snapshot(temporary.path() / "project"));
    require(apply_names_list(editor, plan, "Names"), "nothing was applied");
    const auto& draft = editor.draft();
    const auto select = std::ranges::find(draft.symbols, "select_", &ProjectSymbol::name);
    require(draft.symbols.size() == 3 && select->lead == 12 && draft.required_features.contains("symbol-lead"), "the lead was not recorded");
    validate_structure(draft);
    require(plan_names_list(draft, image, file, "names.csv").empty(), "the second import still changes something");

    // IDA names a table too. The recorded table is part of select_, and so is one that the same list proves.
    const auto with_table = parse_names_list("0x401000,before_\n0x40100c,jpt_401018\n0x401018,select_\n0x40103c,after_\n");
    auto again = plan_names_list(draft, image, with_table, "names.csv");
    require(again.empty() && again.entries[1].outcome == NamesListOutcome::Skip
                && again.entries[1].reason.find("inside select_") != std::string::npos,
            "a name on a recorded table is not skipped: " + again.entries[1].reason);
    auto first = plan_names_list(project, image, with_table, "names.csv");
    require(first.leads.size() == 1 && first.leads[0].lead == 12 && first.entries[1].outcome == NamesListOutcome::Skip
                && first.entries[1].reason == "the address is a jump table in front of select_ (0x401018)",
            "a name on a table hides the table: " + first.entries[1].reason);
    first.confirmed = true;
    save_project_new(project, temporary.path() / "second");
    ProjectEditor other(load_project_snapshot(temporary.path() / "second"));
    require(apply_names_list(other, first, "Names"), "the list with a name on a table was not applied");
    editor.undo();
    require(editor.draft().symbols.empty(), "one undo does not take the import back");

    auto microsoft = code.project(bytes, "msvc6");
    microsoft.symbols.clear();
    require(plan_names_list(microsoft, image, file, "names.csv").leads.empty(), "a Microsoft project got a lead");
}

std::vector<std::string> problems(Project project, const LeadCodeFixture& code, std::string_view function)
{
    derive_format_state(project);
    const auto bytes = code.image();
    const test::TempDir temporary("image-leads");
    save_project_new(project, temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const auto image = parse_pe(bytes);
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto object = d::parse_coff(code.object(), d::object_limits(model.toolchain()));
    const auto inputs = d::no_module_inputs(model, image, listing, *index, function, object, d::find_definition(object, function).value());
    const auto result = d::compare(inputs.original, inputs.yours, d::configured_options(model.diff_configuration()));
    require(result.complete == inputs.original.diagnostics.empty(), "a problem of the original leaves the comparison complete");
    return inputs.original.diagnostics;
}
void a_comparison_is_incomplete_until_the_lead_is_recorded()
{
    const auto code = LeadCodeFixture::usual();
    const auto image = code.image();
    const auto shows = [&](const Project& project, std::string_view function, std::string_view expected) {
        const auto found = problems(project, code, function);
        require(found.size() == 1 && found[0].find(expected) != std::string::npos,
                std::string(function) + ": " + (found.empty() ? "no problem" : found[0]));
    };
    auto project = code.project(image);
    shows(project, "select_", "12 bytes of jump tables in front of this function");
    require(problems(project, code, "before_").empty() && problems(project, code, "after_").empty(), "another function is incomplete");
    symbol_of(project, "before_").size = 0x18;
    shows(project, "before_", "includes the jump tables of the function at 0x00401018");
    project = code.project(image);
    symbol_of(project, "select_").lead = 8;
    shows(project, "select_", "is 8 bytes, but its jump tables take 12");
    symbol_of(project, "select_").lead = 0;
    symbol_of(project, "after_").lead = 4;
    shows(project, "after_", "not proven to be its jump tables");
    project = code.project(image);
    symbol_of(project, "select_").lead = 12;
    require(problems(project, code, "select_").empty(), "the recorded lead is a problem");

    // The same for a function with a module.
    const auto m = mapping();
    const Listing listing(m.project, &m.image);
    const auto& tables = *listing.table_leads(m.image);
    require(tables.leads.size() == 1 && listing.table_leads(m.image).get() == &tables, "the tables are not kept with the listing");
    const test::TempDir temporary("image-leads");
    save_project_new(m.project, temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const auto input = d::project_symbol_input(model, m.image, Listing(model, &m.image), "select_");
    require(std::ranges::any_of(input.diagnostics, [](const auto& text) { return text.find("Record them with symbol-leads") != std::string::npos; }),
            "a function with a module does not ask for its lead");
}
void code_shared_with_the_next_function_compares_by_that_function()
{
    // runs_ has the table, but the jump and both destinations are in shares_, which it runs into. It also jumps there.
    LeadCodeFixture code;
    code.name("before_"); code.code({0xc3, 0x8d, 0x40, 0x00});
    code.address_of(0x1c); code.address_of(0x1d);
    code.name("runs_"); code.code({0x0f, 0x84, 0x0a, 0, 0, 0, 0x40, 0x40});
    code.name("shares_"); code.code({0x2e, 0xff, 0x24, 0x85}); code.address_of(4); code.code({0xc3, 0xc3});
    code.name("after_"); code.code({0xc3});
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto compared = [&](std::uint64_t shares_size) {
        auto project = code.project(bytes);
        symbol_of(project, "runs_").lead = 8;
        if (shares_size) symbol_of(project, "shares_").size = shares_size;
        derive_format_state(project);
        const test::TempDir temporary("image-leads");
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const Listing listing(model, &image);
        const auto index = detail::shared_named_index(model, image);
        const auto object = d::parse_coff(code.object(), d::object_limits(model.toolchain()));
        const auto inputs = d::no_module_inputs(model, image, listing, *index, "runs_", object, d::find_definition(object, "runs_").value());
        require(inputs.original.references.size() == 3 && inputs.original.size == 16, "the original does not have two slots and a branch");
        const auto result = d::compare(inputs.original, inputs.yours, d::configured_options(model.diff_configuration()));
        require(result.complete, "the comparison is incomplete");
        return std::ranges::count_if(result.rows, [](const auto& row) { return row.change != d::Change::Equal; });
    };
    require(compared(0) == 0, "a slot or a branch into a function without a size differs");
    require(compared(10) == 0, "a slot or a branch into a function with a size differs");
    // The mapping says that shares_ ends before the destinations, so they are not in it.
    require(compared(8) == 3, "an address after the end of a function is in it");

    // With one module for all of the code, the scan records the branch as a reference to the other function.
    const auto branches = [&](std::string compiler) {
        auto project = code.owned(bytes, std::move(compiler));
        derive_format_state(project);
        (void)scan_references(project, image, {"m"});
        return std::ranges::count_if(project.references, [](const auto& reference) {
            return reference.kind == RelocationKind::Rel32 && reference.source == Rva{LeadCodeFixture::text + 0x0e}
                && reference.target_id == "shares_" && reference.addend == 8;
        });
    };
    require(branches("watcom10.6") == 1, "the scan leaves out a branch into another function");
    require(branches("msvc6") == 0, "the scan of a Microsoft project changed");
}
void branches_without_a_field_for_a_reference_compare_by_the_place_they_lead_to()
{
    // jumps_ leads into shares_ with an 8-bit distance, and calls an address with two names.
    LeadCodeFixture code;
    code.name("before_"); code.code({0xc3, 0x8d, 0x40, 0x00});
    code.name("jumps_"); code.code({0x74, 0x0a, 0xe8, 9, 0, 0, 0, 0xc3});
    code.name("shares_"); code.code({0x33, 0xc0, 0x40, 0x40, 0x40, 0xc3, 0x8b, 0xc0});
    code.name("twin_a_"); code.name("twin_b_"); code.code({0xc3});
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto differing = [&](bool modules, const auto& change) {
        auto project = modules ? code.owned(bytes) : code.project(bytes);
        for (auto& symbol : project.symbols) if (modules || symbol.name == "jumps_") symbol.size = symbol.name == "twin_a_" || symbol.name == "twin_b_" ? 1 : symbol.name == "before_" ? 4 : 8;
        change(project);
        derive_format_state(project);
        const test::TempDir temporary("image-branches");
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const Listing listing(model, &image);
        const auto object = d::parse_coff(code.object(), d::object_limits(model.toolchain()));
        const auto yours = d::find_definition(object, "jumps_").value();
        const auto options = d::configured_options(model.diff_configuration());
        const auto result = [&] {
            if (modules) {
                const auto original = d::project_symbol_input(model, image, listing, "jumps_", {}, nullptr, true);
                return d::compare(original, d::read_paired_rebuilt_symbol(object, yours, original), options);
            }
            const auto index = detail::shared_named_index(model, image);
            const auto inputs = d::no_module_inputs(model, image, listing, *index, "jumps_", object, yours);
            return d::compare(inputs.original, inputs.yours, options);
        }();
        require(result.complete, "the comparison is incomplete");
        return std::ranges::count_if(result.rows, [](const auto& row) { return row.change != d::Change::Equal; });
    };
    const auto without = [](Project& project, std::string_view name) { std::erase_if(project.symbols, [&](const auto& s) { return s.name == name; }); };
    for (const bool modules : {false, true}) {
        require(differing(modules, [](Project&) {}) == 0, "the same branches differ");
        require(differing(modules, [&](Project& p) { without(p, "twin_a_"); }) == 0, "one of two names in the mapping is not enough");
        require(differing(modules, [&](Project& p) { without(p, "twin_b_"); }) == 0, "the other name in the mapping is not enough");
        // The bytes are the same, but the mapping says that other functions are there.
        require(differing(modules, [](Project& p) { symbol_of(p, "shares_").name = "other_"; }) == 1, "a jump into another function is equal");
        require(differing(modules, [&](Project& p) { without(p, "twin_a_"); symbol_of(p, "twin_b_").name = "other_"; }) == 1, "a call of another function is equal");
    }
}
void an_end_that_shows_no_fill_is_not_the_end()
{
    // Code that only other functions jump to can follow the `ret`, and it is part of the same function.
    const auto extent = [](std::initializer_list<unsigned> after, std::string compiler = "watcom10.6") {
        LeadCodeFixture code;
        code.name("tail_"); code.code({0x40, 0x40, 0x40, 0x40, 0xc3}); code.code(after);
        code.name("next_"); code.code({0x40, 0xc3, 0x8b, 0xc0});
        const auto bytes = code.image();
        const auto image = parse_pe(bytes);
        const auto project = code.project(bytes, std::move(compiler));
        const test::TempDir temporary("image-leads");
        save_project_new(project, temporary.path() / "project");
        const auto model = load_project_read_view(temporary.path() / "project");
        const Listing listing(model, &image);
        const auto index = detail::shared_named_index(model, image);
        return d::ownerless_symbol_input(model, image, listing, "tail_", *index)->extent;
    };
    require(extent({0x33, 0xc0, 0xc3, 0x8d, 0x40, 0, 0x90}) != "discovered", "an end with code after it is trusted");
    require(extent({0x33, 0xc0, 0xc3, 0x8d, 0x40, 0, 0x90}, "msvc6") == "discovered", "a Microsoft project changed");
    require(extent({0x8d, 0x40, 0x00}) == "discovered", "an end with fill after it is not trusted");
}
void an_object_read_without_the_compiler_compares_like_its_file()
{
    // The object pages read an object before they know the mapping, and give it to the reports.
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    const auto file = temporary.path() / "module.obj";
    const auto object = code.object();
    std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
    const auto plain = std::make_shared<const d::Object>(d::load_coff(file));
    require(plain->table_leads(0).empty(), "the object was read with the compiler");
    const auto with_lead = [&](Project project, std::string_view name) {
        symbol_of(project, "select_").lead = 12;
        derive_format_state(project);
        save_project_new(project, temporary.path() / name);
        return load_project_read_view(temporary.path() / name);
    };
    const auto rows = [](const std::string& json) {
        std::map<std::string, std::string> out;
        const auto report = Json::parse(json);
        const auto& symbols = report.contains("symbols") ? report.at("symbols") : report.at("units").at(0).at("symbols");
        for (const auto& row : symbols)
            for (const auto* key : {"state", "strict_percent", "strict_score", "diagnostics"})
                if (row.contains(key)) out[row.at("name").get<std::string>()] += row.at(key).dump() + " ";
        return out;
    };
    {
        const auto model = with_lead(code.project(bytes), "names");
        d::ImageModeOptions options;
        options.rebuilt_object = file;
        const auto expected = rows(d::image_mode_report(model, image, options).json);
        require(expected.at("select_").find("100") != std::string::npos, "select_ does not match itself: " + expected.at("select_"));
        options.rebuilt_capture = plain;
        require(rows(d::image_mode_report(model, image, options).json) == expected, "an image report reads a given object differently");
    }
    const auto model = with_lead(code.owned(bytes), "modules");
    d::ProjectReportOptions options;
    options.rebuilt_object = file;
    const auto expected = rows(d::project_report(model, image, options).json);
    options.rebuilt_capture = plain;
    require(rows(d::project_report(model, image, options).json) == expected, "a project report reads a given object differently");
}
void an_import_jump_is_in_no_function()
{
    // calls_ calls the jump that the linker added after last_, and then a place inside last_.
    LeadCodeFixture code;
    code.name("calls_"); code.code({0xe8, 0x0b, 0, 0, 0, 0xe8, 4, 0, 0, 0, 0xc3, 0x90});
    code.name("last_"); code.code({0x40, 0xc3, 0x40, 0xc3});
    code.code({0xff, 0x25}); code.address(0x2000);
    auto bytes = code.image();
    testing::put32(bytes, testing::SyntheticPe::directories + 12 * 8, 0x2000);
    testing::put32(bytes, testing::SyntheticPe::directories + 12 * 8 + 4, 8);
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    save_project_new(code.project(bytes), temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const Listing listing(model, &image);
    const auto index = detail::shared_named_index(model, image);
    const auto original = d::ownerless_symbol_input(model, image, listing, "calls_", *index, {}, nullptr);
    require(original->input.references.size() == 2, "the original does not have two calls");
    const auto& import = original->input.references[0];
    require(import.no_name && import.observed_address == 0x401010, "the import jump counts as part of last_");
    require(original->input.references[1].target_name == "last_" && original->input.references[1].addend == 2, "a call into last_ has another target");
}
void a_scan_reads_a_number_that_looks_like_an_address_as_a_number()
{
    auto code = LeadCodeFixture::usual();
    const auto number = code.size() + 1, address = number + 5;
    code.code({0xb8, 0x00, 0x30, 0x40, 0x00, 0xb9}); // mov eax, 0x403000, and mov ecx, the address of the data.
    code.address(LeadCodeFixture::data);
    code.code({0xc3});
    code.functions.erase("after_");
    code.functions["numbers_"] = number - 1;
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto stored = [&](std::string compiler, std::uint32_t field) {
        auto project = code.owned(bytes, std::move(compiler));
        project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
        derive_format_state(project);
        (void)scan_references(project, image, {"m"});
        return std::ranges::any_of(project.references, [&](const auto& row) { return row.source == Rva{LeadCodeFixture::text + field}; });
    };
    require(stored("watcom10.6", address), "the scan does not record an address");
    require(!stored("watcom10.6", number), "the scan records a number as an address");
    require(stored("msvc6", number), "the scan of a Microsoft project changed");
}

void a_directory_without_an_address_counts_as_no_relocations()
{
    const auto code = LeadCodeFixture::usual();
    const auto scanned = [&](const std::vector<std::byte>& bytes) {
        auto project = code.owned(bytes);
        project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
        derive_format_state(project);
        const auto summary = scan_references(project, parse_pe(bytes), {"m"});
        return std::pair(summary, project.references.size());
    };
    const auto [with, recorded] = scanned(code.image());
    const auto [empty, kept] = scanned(code.image_without_addresses());
    const auto [none, same] = scanned(code.image(false));
    require(recorded && kept == same && kept >= recorded, "the scan drops operands because the directory lists no address");
    const auto noted = [](const ScanSummary& summary) {
        return std::ranges::any_of(summary.notes, [](const auto& note) { return note.find("base relocation") != std::string::npos; });
    };
    require(!noted(with) && !noted(empty) && !noted(none), "a note about an operand without a base relocation");

    const test::TempDir temporary("image-leads");
    int saved = 0;
    const auto leads = [&](const std::vector<std::byte>& bytes) {
        save_project_new(code.project(bytes), temporary.path() / std::to_string(++saved));
        const auto view = load_project_read_view(temporary.path() / std::to_string(saved));
        return detail::image_table_leads(view, parse_pe(bytes)).leads.size();
    };
    require(leads(code.image()) == 1 && leads(code.image_without_addresses()) == leads(code.image(false)), "an empty directory proves or refuses a table");
}

void a_scan_gives_the_total_of_operands_without_a_base_relocation()
{
    const auto notes_of = [](unsigned count) {
        auto code = LeadCodeFixture::usual();
        code.name("numbers_");
        for (unsigned n = 0; n < count; ++n) code.code({0xb8, 0x00, 0x30, 0x40, 0x00}); // mov eax, 0x403000
        code.code({0xc3});
        const auto bytes = code.image();
        auto project = code.owned(bytes);
        project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
        derive_format_state(project);
        auto notes = scan_references(project, parse_pe(bytes), {"m"}).notes;
        std::erase_if(notes, [](const auto& note) { return note.find("base relocation") == std::string::npos; });
        return notes;
    };
    const auto one = notes_of(1), many = notes_of(70);
    require(one.size() == 2 && one[0].starts_with("1 operand looks like an address without a base relocation"),
            "no total for one operand");
    require(one[1].find("the original has no base relocation for it") != std::string::npos, "no place for one operand");
    require(!many.empty() && many[0].starts_with("70 operands look like addresses without a base relocation"), "the total is cut off with the places");
}

void a_sweep_stops_at_a_table()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const auto swept = [&](std::uint32_t from, std::string compiler, std::uint32_t lead = 0) {
        auto project = code.project(bytes, std::move(compiler));
        symbol_of(project, "select_").lead = lead;
        derive_format_state(project);
        return Listing(project, &image).sweep(Rva{from}, false);
    };
    const auto found = swept(0x1000, "watcom10.6");
    require(found.end == 0x100c && found.reason == SweepEnd::Table, "a sweep runs into a table that is not recorded");
    require(swept(0x1000, "watcom10.6", 12).end == 0x100c, "a sweep runs into a recorded table");
    const auto inside = swept(0x1010, "watcom10.6");
    require(inside.end == 0x1010 && !inside.instructions && inside.reason == SweepEnd::Table, "a sweep reads a table as code");
    require(swept(0x1000, "msvc6").end > 0x100c, "a Microsoft project stops at a table");
}
void locate_ranks_the_code_after_the_table()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    const auto object = d::parse_coff(code.object(), d::object_limits("watcom10.6"));
    const auto yours = d::read_rebuilt_symbol(object, d::find_definition(object, "select_").value());
    require(yours.lead == 12, "your function has no table");
    const auto first = [&](bool named) {
        auto project = code.project(bytes);
        if (named) {
            symbol_of(project, "select_").name = "other_";
            symbol_of(project, "select_").lead = 12;
        } else std::erase_if(project.symbols, [](const auto& s) { return s.id == "select_"; });
        derive_format_state(project);
        const auto root = temporary.path() / (named ? "named" : "unnamed");
        save_project_new(project, root);
        const auto model = load_project_read_view(root);
        const auto names = detail::shared_named_index(model, image);
        const auto found = d::locate_one(*d::shared_locate_index(names, image), yours, {}, nullptr, &object);
        require(!found.empty(), "nothing was found");
        return found[0];
    };
    const auto named = first(true);
    require(named.name == "other_" && named.rva == 0x1018 && named.similarity == 100 && named.strict_percent == 100.0,
            "the function with a table is not the best candidate");
    const auto unnamed = first(false);
    require(!unnamed.mapped && unnamed.rva == 0x1018 && unnamed.similarity > 90,
            "code without a name does not start after its table: " + std::to_string(unnamed.rva));
}
// The linker's zeros between objects decode as instructions that take in the start of the next function, and a function
// can end in a jump. Neither may hide where the next one starts.
void locate_finds_starts_after_zeros_and_after_a_jump()
{
    LeadCodeFixture code;
    code.name("leaves_");
    code.code({0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    code.name("empty_");
    code.code({0xc3, 0x8d, 0x40, 0x00});
    code.name("first_");
    code.code({0x53, 0x51, 0x56, 0x57, 0x89, 0xc6, 0x89, 0xd7, 0x01, 0xfe, 0x5f, 0x5e, 0x59, 0x5b, 0xc3, 0x90});
    code.name("jumps_");
    code.code({0xe9, 0xd7, 0xff, 0xff, 0xff, 0x8d, 0x40, 0x00});
    code.name("second_");
    code.code({0x55, 0x89, 0xe5, 0x31, 0xc9, 0x29, 0xd0, 0xf7, 0xd8, 0x21, 0xc8, 0x5d, 0xc3});
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    auto project = code.project(bytes);
    project.symbols.clear();
    derive_format_state(project);
    save_project_new(project, temporary.path() / "project");
    const auto model = load_project_read_view(temporary.path() / "project");
    const auto index = d::shared_locate_index(detail::shared_named_index(model, image), image);
    const auto object = d::parse_coff(code.object(), d::object_limits("watcom10.6"));
    for (const auto& [name, start] : {std::pair{"first_", 0x1014u}, std::pair{"second_", 0x102cu}}) {
        const auto yours = d::read_rebuilt_symbol(object, d::find_definition(object, name).value());
        const auto found = d::locate_one(*index, yours, {}, nullptr, &object);
        require(!found.empty() && found[0].rva == start && found[0].similarity == 100,
                std::string(name) + " is found at another start" + (found.empty() ? "" : ": " + std::to_string(found[0].rva)));
    }
}
void create_module_gives_a_function_its_table()
{
    const auto code = LeadCodeFixture::usual();
    const auto bytes = code.image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    const auto objects = temporary.path() / "objects";
    std::filesystem::create_directories(objects);
    const auto object = code.object();
    std::ofstream(objects / "yours.obj", std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
    auto project = code.project(bytes);
    symbol_of(project, "select_").lead = 12;
    project.symbols.push_back({"value", "_value", {}, {}, Rva{LeadCodeFixture::data}, SymbolBinding::External, SymbolKind::Data});
    derive_format_state(project);
    save_project_new(project, temporary.path() / "project");
    ProjectEditor editor(load_project_snapshot(temporary.path() / "project"));
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.capture_create_module = true;
    const auto view = [&] { return ProjectReadView::retain(editor.retain_revision()); };
    // Without its lead, the message says what is missing.
    editor.apply("Forget the lead", [](Project& draft) { symbol_of(draft, "select_").lead = 0; });
    const auto unrecorded = d::image_mode_report(view(), image, options);
    const auto left = d::plan_create_module(view(), image, unrecorded.inputs).preview().dump();
    require(left.find("select_ has jump tables in front of it that the mapping does not record yet. Record them with symbol-leads") != std::string::npos,
            "the message does not name symbol-leads: " + left);
    editor.apply("Record the lead", [](Project& draft) { symbol_of(draft, "select_").lead = 12; });
    const auto before = d::image_mode_report(view(), image, options);
    require(d::apply_create_module(editor, image, d::plan_create_module(view(), image, before.inputs)), "nothing was created");
    const auto owner_of = [&](std::string_view id) {
        const auto& symbol = symbol_of(const_cast<Project&>(editor.draft()), id);
        return *std::ranges::find(editor.draft().contributions, symbol.contribution_id, &Contribution::id);
    };
    const auto owner = owner_of("select_");
    require(owner.rva.value <= 0x100c && std::uint64_t{owner.rva.value} + owner.size >= 0x1039, "the allocation leaves out the table");
    require(symbol_of(const_cast<Project&>(editor.draft()), "select_").lead == 12 && symbol_of(const_cast<Project&>(editor.draft()), "select_").rva == Rva{0x1018},
            "the function lost its table");
    for (const std::uint32_t slot : {0x100c, 0x1010, 0x1014})
        require(std::ranges::any_of(editor.draft().references, [&](const auto& r) { return r.source.value == slot && r.target_id == "select_"; }),
                "a slot has no relocation");
    for (const auto& finding : check_project(editor.draft(), {}, &image))
        require(false, "Check has a finding after Create module: " + finding.message);

    // The function moves to another module with its table.
    editor.apply("Another module", [&](Project& draft) {
        draft.modules.push_back({"n", "Other", "other.obj", "modules/n.toml"});
        for (auto& allocation : draft.contributions) allocation.module_id = "n";
        symbol_of(draft, "select_").size = 0x21;
    });
    const auto again = d::image_mode_report(view(), image, options);
    require(d::move_symbol_owner(editor, image, again.inputs, "yours.obj", "select_"), "the function did not move");
    const auto moved = owner_of("select_");
    require(moved.module_id != "n" && moved.rva == Rva{0x100c} && owner_of("before_").module_id == "n" && owner_of("after_").module_id == "n",
            "the function did not move with its table alone");
}
// Watcom shares the end of a function with the next one: `runs_` runs into the `ret` that is all of `ret_`. Without
// the name of `ret_`, the original's `runs_` seems longer than yours, which must not refuse that name.
void a_name_at_the_end_of_code_that_runs_on_is_proposed()
{
    const auto made = [](unsigned value) {
        LeadCodeFixture code;
        code.name("runs_");
        code.code({0xb8, value, 0, 0, 0, 0x40, 0x40, 0x90});
        code.name("ret_");
        code.code({0xc3, 0x8d, 0x40, 0x00});
        code.name("takes_");
        code.code({0x31, 0xd2, 0xb8}); code.address_of(0x08); code.code({0xc3});
        return code;
    };
    const auto bytes = made(1).image();
    const auto image = parse_pe(bytes);
    for (const unsigned value : {1u, 2u}) {
        const test::TempDir temporary("image-leads");
        const auto objects = temporary.path() / "objects";
        std::filesystem::create_directories(objects);
        const auto object = made(value).object();
        std::ofstream(objects / "yours.obj", std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
        auto project = made(1).project(bytes);
        std::erase_if(project.symbols, [](const auto& s) { return s.id == "ret_"; });
        derive_format_state(project);
        save_project_new(project, temporary.path() / "project");
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        options.capture_name_proposals = true;
        const auto rows = d::image_mode_report(load_project_read_view(temporary.path() / "project"), image, options).name_proposals.rows;
        const auto row = std::ranges::find(rows, "ret_", &d::NameProposal::proposed);
        require(row != rows.end() && row->rva == 0x1008, "the name is not proposed");
        require(row->selectable == (value == 1), value == 1 ? "the name is refused: " + row->conflict
                                                            : "the name is accepted inside code that differs from yours");
    }
}
// Create module runs again after each round of names. A name that comes later must find its bytes free, or in the
// allocation that has them.
void a_name_that_comes_later_gets_its_owner()
{
    const auto made = [](bool yours) {
        LeadCodeFixture code;
        code.name("pads_");
        code.code({0xb8, 1, 0, 0, 0, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0xc3});
        // Your object has fill here and the original has none, so nothing in the original shows where the function ends.
        if (yours) code.code({0x8d, 0x44, 0x20, 0x00});
        code.name("later_");
        code.code({0x31, 0xc0, 0x42, 0xc3});
        code.name("runs_");
        code.code({0xb8, 7, 0, 0, 0, 0x40, 0x40, 0x90});
        code.name("ret_");
        code.code({0xc3, 0x8d, 0x40, 0x00});
        return code;
    };
    const auto bytes = made(false).image();
    const auto image = parse_pe(bytes);
    const test::TempDir temporary("image-leads");
    const auto objects = temporary.path() / "objects";
    std::filesystem::create_directories(objects);
    const auto object = made(true).object();
    std::ofstream(objects / "yours.obj", std::ios::binary).write(reinterpret_cast<const char*>(object.data()), static_cast<std::streamsize>(object.size()));
    const auto complete = made(false).project(bytes);
    auto project = complete;
    std::erase_if(project.symbols, [](const auto& s) { return s.id == "ret_" || s.id == "later_"; });
    derive_format_state(project);
    save_project_new(project, temporary.path() / "project");
    ProjectEditor editor(load_project_snapshot(temporary.path() / "project"));
    d::ImageModeOptions options;
    options.rebuilt_root = objects;
    options.capture_create_module = true;
    const auto create = [&] {
        const auto report = d::image_mode_report(ProjectReadView::retain(editor.retain_revision()), image, options);
        return d::apply_create_module(editor, image, d::plan_create_module(ProjectReadView::retain(editor.retain_revision()), image, report.inputs));
    };
    const auto owner_of = [&](std::string_view id) { return symbol_of(const_cast<Project&>(editor.draft()), id).contribution_id; };
    require(create() && !owner_of("pads_").empty() && !owner_of("runs_").empty(), "the first functions got no module");
    const auto allocations = [&]() -> const auto& { return editor.draft().contributions; };
    require(std::ranges::find(allocations(), owner_of("pads_"), &Contribution::id)->size == 12, "the allocation has the fill of your object");
    const auto count = allocations().size();
    for (const auto* name : {"later_", "ret_"}) {
        editor.apply("Add a name", [&](Project& draft) { draft.symbols.push_back(*std::ranges::find(complete.symbols, std::string_view(name), &ProjectSymbol::id)); });
        require(create(), std::string(name) + " got no module");
    }
    require(!owner_of("later_").empty() && owner_of("later_") != owner_of("pads_"), "the function after the fill got no allocation");
    require(owner_of("ret_") == owner_of("runs_") && allocations().size() == count + 1, "the shared end is not in the allocation that has it");
    for (const auto& finding : check_project(editor.draft(), {}, &image)) require(false, "Check has a finding: " + finding.message);
}
// Create module leaves out the fill behind a function, but not the zeros of a table that the function reads.
void zeros_of_a_table_are_not_fill()
{
    // mov al, cs:[eax + the table]; ret; eight zeros.
    d::SymbolInput yours;
    for (const auto value : {0x2e, 0x8a, 0x80, 0, 0, 0, 0, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0}) yours.bytes.push_back(static_cast<std::byte>(value));
    yours.size = yours.bytes.size();
    yours.extent_source = d::ExtentSource::FromObject;
    const auto original = yours;
    const auto profile = toolchain_profile("watcom10.6");
    require(d::created_size(original, yours, profile) == 8, "zeros that nothing reads are not left out");
    yours.references.push_back({.offset = 3, .type = 6, .local_target_offset = 8});
    require(d::created_size(original, yours, profile) == 16, "the zeros of a table are left out");
}
} // namespace

int main(int argc, char** argv)
{
    return test::run(argc, argv, {
        {"zeros_of_a_table_are_not_fill", zeros_of_a_table_are_not_fill},
        {"a_table_is_proven_from_the_entry_of_its_function", a_table_is_proven_from_the_entry_of_its_function},
        {"two_tables_of_one_function_are_one_lead", two_tables_of_one_function_are_one_lead},
        {"other_places_are_not_leads", other_places_are_not_leads},
        {"tables_without_proof_say_why", tables_without_proof_say_why},
        {"symbol_leads_proposes_the_lead_and_moves_references_to_the_function", symbol_leads_proposes_the_lead_and_moves_references_to_the_function},
        {"symbol_leads_says_what_is_in_the_way", symbol_leads_says_what_is_in_the_way},
        {"a_names_list_records_the_leads_in_the_same_change", a_names_list_records_the_leads_in_the_same_change},
        {"a_comparison_is_incomplete_until_the_lead_is_recorded", a_comparison_is_incomplete_until_the_lead_is_recorded},
        {"code_shared_with_the_next_function_compares_by_that_function", code_shared_with_the_next_function_compares_by_that_function},
        {"an_object_read_without_the_compiler_compares_like_its_file", an_object_read_without_the_compiler_compares_like_its_file},
        {"an_import_jump_is_in_no_function", an_import_jump_is_in_no_function},
        {"a_scan_reads_a_number_that_looks_like_an_address_as_a_number", a_scan_reads_a_number_that_looks_like_an_address_as_a_number},
        {"a_directory_without_an_address_counts_as_no_relocations", a_directory_without_an_address_counts_as_no_relocations},
        {"a_scan_gives_the_total_of_operands_without_a_base_relocation", a_scan_gives_the_total_of_operands_without_a_base_relocation},
        {"a_sweep_stops_at_a_table", a_sweep_stops_at_a_table},
        {"locate_ranks_the_code_after_the_table", locate_ranks_the_code_after_the_table},
        {"locate_finds_starts_after_zeros_and_after_a_jump", locate_finds_starts_after_zeros_and_after_a_jump},
        {"create_module_gives_a_function_its_table", create_module_gives_a_function_its_table},
        {"a_list_of_values_is_in_the_lead_that_is_recorded", a_list_of_values_is_in_the_lead_that_is_recorded},
        {"create_module_gives_a_function_its_list_of_values", create_module_gives_a_function_its_list_of_values},
        {"a_name_at_the_end_of_code_that_runs_on_is_proposed", a_name_at_the_end_of_code_that_runs_on_is_proposed},
        {"a_name_that_comes_later_gets_its_owner", a_name_that_comes_later_gets_its_owner},
        {"an_end_that_shows_no_fill_is_not_the_end", an_end_that_shows_no_fill_is_not_the_end},
        {"branches_without_a_field_for_a_reference_compare_by_the_place_they_lead_to", branches_without_a_field_for_a_reference_compare_by_the_place_they_lead_to},
    });
}
