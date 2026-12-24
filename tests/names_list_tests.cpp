#include "diffzilla/names_list.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/listing.hpp"
#include "names_list_fixture.hpp"
#include "watcom_debug_fixture.hpp"
#include "watcom_debug.hpp"
#include "test_case.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <map>
#include <set>

namespace
{
using namespace diffzilla;
using ::diffzilla::test::need;
using testing::names_function;
using testing::names_hex;

PeImage original() { return parse_pe(testing::names_list_image()); }

Project mapping(const PeImage& image)
{
    return create_project(image, "Names list fixture", "names.exe");
}

std::string va(std::uint32_t rva) { return names_hex(testing::names_base + rva); }

const NamesListEntry& at_line(const NamesListPlan& plan, std::size_t line)
{
    const auto found = std::ranges::find(plan.entries, line, &NamesListEntry::line);
    need(found != plan.entries.end(), "The plan lost line " + std::to_string(line));
    return *found;
}

const ProjectSymbol* named(const Project& project, std::string_view name)
{
    const auto found = std::ranges::find(project.symbols, name, &ProjectSymbol::name);
    return found == project.symbols.end() ? nullptr : &*found;
}

ProjectSymbol symbol(std::string id, std::string name, std::uint32_t rva, SymbolKind kind,
                     std::optional<std::uint64_t> size = std::nullopt)
{
    ProjectSymbol out;
    out.id = std::move(id);
    out.name = std::move(name);
    out.rva = Rva{rva};
    out.kind = kind;
    out.size = size;
    return out;
}

TEST_CASE(reads_every_spelling_a_person_or_tool_writes)
{
    const std::string long_name = "?" + std::string(6000, 'x') + "@@YAXXZ";
    const std::string text = "\xef\xbb\xbf" "address,name,size,kind\r\n"
                             "# exported by hand\r\n"
                             "\r\n"
                             "0x401200,_first\r\n"
                             "401210 , _second , 0x20 , FUNCTION \r\n"
                             "  # an indented comment\n"
                             "0X402000,\"std::pair<int, char>::first\",8,data\n"
                             "0x402010,\"say \"\"hi\"\"\",,data\n"
                             "0x401220," + long_name + "\n"
                             "0x403000,  \" padded \"  ,16\n";
    const auto file = parse_names_list(text);
    need(file.header && file.rejected.empty(), "A header, a BOM, CRLF and comments were not accepted");
    need(file.rows.size() == 6, "Expected six rows, got " + std::to_string(file.rows.size()));
    need(file.lines == 10, "The file has ten lines, got " + std::to_string(file.lines));
    need(file.rows[0].line == 4 && file.rows[0].address == 0x401200 && file.rows[0].name == "_first"
             && !file.rows[0].size && !file.rows[0].kind,
         "The first row was read wrongly");
    need(file.rows[1].address == 0x401210 && file.rows[1].name == "_second" && file.rows[1].size == 0x20
             && file.rows[1].kind == SymbolKind::Function,
         "Spaces, no 0x and an upper-case kind were not accepted");
    need(file.rows[2].line == 7 && file.rows[2].address == 0x402000
             && file.rows[2].name == "std::pair<int, char>::first" && file.rows[2].size == 8
             && file.rows[2].kind == SymbolKind::Data,
         "A quoted name with a comma and a space was not kept whole");
    need(file.rows[3].name == "say \"hi\"" && !file.rows[3].size, "A doubled quote or an empty size was misread");
    need(file.rows[4].name == long_name, "A very long name was cut");
    need(file.rows[5].name == " padded " && file.rows[5].size == 16, "A quoted name lost its own spaces");
    const auto plain = parse_names_list("0x401200,_first\n0x401210,_second");
    need(!plain.header && plain.rows.size() == 2 && plain.rows[1].name == "_second",
         "A file without a header or a final line break was not read");
    need(parse_names_list("").rows.empty() && parse_names_list("\xef\xbb\xbf").rows.empty(),
         "An empty file is a names list with no rows");
}

TEST_CASE(names_list_grades_existing_symbols)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols.push_back(symbol("existing", "_existing", 0x2000, SymbolKind::Data));
    const auto csv = "address,name,identity_grade,identity_basis,extent_grade,extent_basis,extent_size,ticked\n";
    const auto row = va(0x2000) + ",_existing,";
    const auto plan = plan_names_list(project, image, parse_names_list(csv + row + "inferred,Uses match,attested,Exact allocation,8,1\n"));
    need(!plan.empty() && plan.counts.grades_changed == 2 && plan.entries.front().outcome == NamesListOutcome::Grade,
         "Grade-only row did not preview as a change");
    apply_names_list(project, plan, nullptr, &image);
    const auto grades = project_grades(project);
    need(grades.size() == 2 && !named(project, "_existing")->size, "Extent grade wrote symbol size or lost a grade");
    const auto extent = std::ranges::find(grades, GradeAxis::Extent, &Grade::axis);
    need(extent != grades.end() && extent->start == 0x2000 && extent->end == 0x2008, "Wrong extent assertion");
    const auto unchanged = plan_names_list(project, image, parse_names_list(csv + row + "clear,,clear,,,0\n"));
    need(unchanged.empty(), "Unticked row changed a grade");
    const auto clear = plan_names_list(project, image, parse_names_list(csv + row + "clear,,clear,,,1\n"));
    need(clear.counts.grades_changed == 2 && clear.digest != plan.digest, "Clear did not preview or seal both changes");
    apply_names_list(project, clear, nullptr, &image);
    need(project_grades(project).empty() && !project.required_features.contains(annotation_feature), "Clear retained grades or feature");
}

TEST_CASE(added_names_repoint_stored_relocations)
{
    const auto image = original();
    for (const auto& old_target : {std::string{}, std::string{"gone"}}) {
    auto project = mapping(image);
    project.modules.push_back({"m","Module","unit.obj","modules/m.toml"});
    project.contributions.push_back({"code","m",project.sections.front().id,Rva{0x1000},0x100,SectionKind::Code,1});
    project.references.push_back({"call", "code", Rva{0x1001}, RelocationKind::Rel32, old_target, 0,
                                  Rva{names_function(0)}, ReferenceState::Accepted});
    const auto plan = plan_names_list(project, image, parse_names_list(va(names_function(0)) + ",_new\n"));
    apply_names_list(project, plan);
    need(project.references[0].target_id == project.symbols[0].id && project.references[0].addend == 0,
         "B9: adding a name must repoint the stored relocation: "+old_target);
    }
}

TEST_CASE(many_relocations_are_repointed_with_their_own_ids)
{
    const auto image = original();
    auto project = mapping(image);
    project.modules.push_back({"m", "Module", "unit.obj", "modules/m.toml"});
    project.contributions.push_back({"code", "m", project.sections.front().id, Rva{0x1000}, 0x400, SectionKind::Code, 1});
    // IDs too long for the text to be inside the record itself.
    std::set<std::string> ids;
    for (std::uint32_t i = 0; i < 64; ++i) {
        project.references.push_back({"a-relocation-with-a-long-identifier-" + std::to_string(1000 + i), "code", Rva{0x1000 + 5 * i},
                                      RelocationKind::Rel32, "gone", 0, Rva{names_function(0)}, ReferenceState::Accepted});
        ids.insert(project.references.back().id);
    }
    auto plan = plan_names_list(project, image, parse_names_list(va(names_function(0)) + ",_new\n"));
    // A relocation to a jump table can be in a plan twice, for the table and for the function behind it.
    const auto once = plan.rebinds;
    plan.rebinds.insert(plan.rebinds.end(), once.begin(), once.end());
    apply_names_list(project, plan);
    std::set<std::string> after;
    for (const auto& reference : project.references) {
        need(reference.target_id == project.symbols[0].id, "A relocation was not re-pointed: " + reference.id);
        after.insert(reference.id);
    }
    need(after == ids, "Re-pointing changed relocation IDs");
}

TEST_CASE(ticked_renames_share_the_names_list_rules)
{
    const auto image=original();auto project=mapping(image);
    project.symbols.push_back(symbol("old","_old",names_function(0),SymbolKind::Function));
    project.symbols.push_back(symbol("taken","_taken",names_function(1),SymbolKind::Function));
    const auto text="address,name,current,ticked\n"+va(names_function(0))+",_new,_old,1\n";
    const auto file=parse_names_list(text);
    const auto no_rename=plan_names_list(project,image,file);
    need(no_rename.empty(),"An unticked rename changed the mapping");
    const auto plan=plan_names_list(project,image,file,{},nullptr,true);
    need(plan.counts.renamed==1 && plan.counts.added==0,"The ticked row was not a rename");
    apply_names_list(project,plan);need(project.symbols[0].id=="old" && project.symbols[0].name=="_new","A rename replaced the symbol identity");
    const auto unchecked=plan_names_list(project,image,parse_names_list("address,name,current,ticked\n"+va(names_function(0))+",_next,_new,0\n"),{},nullptr,true);
    need(unchecked.empty(),"An unchecked row changed the mapping");
    const auto clash=plan_names_list(project,image,parse_names_list(va(names_function(0))+",_taken\n"),{},nullptr,true);
    need(clash.empty() && clash.entries[0].reason.find("another address")!=std::string::npos,"A tick bypassed a used name");
}

TEST_CASE(reviewed_replacements_only_change_selected_linkage_names)
{
    const auto image = original();
    auto project = mapping(image);
    const auto data_section = std::ranges::find(project.sections, ".data", &LogicalSection::name);
    need(data_section != project.sections.end(), "Fixture needs a data section");
    project.modules.push_back({"m", "Module", "unit.obj", "modules/m.toml"});
    project.contributions.push_back({"data", "m", data_section->id, Rva{0x2000}, 0x20, SectionKind::Data, 4});
    project.contributions.push_back({"code", "m", project.sections.front().id, Rva{0x1000}, 0x100, SectionKind::Code, 1});
    project.types.push_back({"type", "Counter", 4, 4, {}});
    auto old = symbol("old", "old_counter", 0x2000, SymbolKind::Data, 4);
    old.contribution_id = "data";
    old.display_name = "Counter display";
    old.binding = SymbolBinding::Local;
    old.type_id = "type";
    old.catalog_id = "counter_catalog";
    old.provenance = "alias_source:1";
    project.symbols.push_back(old);
    project.symbols.push_back(symbol("other", "other_counter", 0x2010, SymbolKind::Data));
    project.references.push_back({"counter_ref", "code", Rva{0x1001}, RelocationKind::Dir32, "other", -16,
                                  Rva{0x2000}, ReferenceState::Accepted});
    project.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"},
                                    {{"alias_source", "Observed before", image.sha256(), "1"}}});
    project.extra_tables.push_back({"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
                                    {{"alias", "old", "prior_counter", "alias_source", "1"}}});
    const auto csv = parse_names_list("0x402000,new_counter,8\n0x402010,would_replace\n0x402030,added\n");
    const auto review = review_names_list(project, image, csv);
    need(review.counts.renamed == 0 && review.counts.added == 1 && review.counts.skipped == 2,
         "A plain CSV approved a replacement");
    const auto& candidate = at_line(review, 1);
    need(candidate.replacement_available && candidate.symbol == "old" && candidate.current_name == "old_counter"
         && candidate.address == 0x402000 && candidate.name == "new_counter", "The review lost the same-address identity");
    const std::array<std::size_t, 1> selected{1}, other{2};
    const auto plan = select_names_list_replacements(review, selected);
    need(plan.digest != review.digest && plan.digest != select_names_list_replacements(review, other).digest,
         "The digest did not distinguish selected lines");
    need(plan.counts.renamed == 1 && plan.counts.added == 1 && plan.counts.skipped == 1 && plan.rebinds.empty(),
         "The review replaced an unselected name or moved a relocation");
    auto copy = project;
    apply_names_list(copy, plan);
    const auto* changed = named(copy, "new_counter");
    need(changed && changed->id == old.id && changed->rva == old.rva && changed->display_name == old.display_name
         && changed->binding == old.binding && changed->contribution_id == old.contribution_id
         && changed->kind == old.kind && changed->size == old.size && changed->type_id == old.type_id
         && changed->catalog_id == old.catalog_id && changed->provenance == old.provenance,
         "Applying the replacement changed a field other than the linkage name");
    need(named(copy, "other_counter") && !named(copy, "would_replace") && named(copy, "added"),
         "Apply did not respect the selected subset and ordinary addition");
    need(copy.references.size() == 1 && copy.references[0].target_id == "other" && copy.references[0].addend == -16
         && copy.extra_tables[1].rows == project.extra_tables[1].rows, "Replacement changed a relocation or alias");

    for (const auto concurrent_rename : {false, true}) {
        auto stale = project;
        if (concurrent_rename) stale.symbols[0].name = "different_now";
        else stale.symbols[0].size = 8;
        bool refused = false;
        try { apply_names_list(stale, plan); }
        catch (const ValidationError& error) { refused = std::string_view(error.what()).find("mapping changed") != std::string_view::npos; }
        need(refused && stale.symbols.size() == project.symbols.size() && !named(stale, "new_counter"),
             "A stale review changed the mapping");
        need(review_names_list(stale, image, csv).digest != review.digest, "Replanning reused a stale digest");
    }
}

TEST_CASE(replacement_review_refuses_ambiguous_or_colliding_rows)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols.push_back(symbol("first", "first_old", 0x2000, SymbolKind::Data, 4));
    project.symbols.push_back(symbol("second", "second_old", 0x2010, SymbolKind::Data));
    project.symbols.push_back(symbol("alias", "also_here", 0x2010, SymbolKind::Data));
    project.symbols.push_back(symbol("third", "third_old", 0x2020, SymbolKind::Data));
    project.symbols.push_back(symbol("function", "old_fn", names_function(0), SymbolKind::Function));
    const auto file = parse_names_list("address,name,kind\n0x402000,pending,data\n0x402008,pending,data\n"
        "0x402010,new_at_ambiguous,data\n0x402020,first_old,data\n" + va(names_function(0))
        + ",wrong_kind,data\n0x402001,inside,data\n");
    const auto plan = review_names_list(project, image, file);
    const std::array reasons{"same name", "same name", "Several symbols", "already uses", "list says data", "inside"};
    for (std::size_t i = 0; i < reasons.size(); ++i) {
        const std::array selected{i + 2};
        const auto& row = at_line(plan, selected.front());
        need(!row.replacement_available && row.reason.find(reasons[i]) != std::string::npos, "Wrong refusal: " + row.reason);
        bool refused = false;
        try { (void)select_names_list_replacements(plan, selected); }
        catch (const ValidationError&) { refused = true; }
        need(refused, "A refused row could be selected");
    }
    const auto duplicate = review_names_list(project, image, parse_names_list("address,name,current,ticked\n"
        "0x402000,first_new,first_old,1\n0x402000,first_new,first_old,1\n0x402020,third_new,third_old,0\n"));
    need(duplicate.empty() && at_line(duplicate, 2).replacement_available && !at_line(duplicate, 3).replacement_available
         && !at_line(duplicate, 4).replacement_available, "File ticks or duplicate rows changed selection");
    const std::array<std::size_t, 2> repeated{2, 2};
    bool refused = false;
    try { (void)select_names_list_replacements(duplicate, repeated); }
    catch (const ValidationError&) { refused = true; }
    need(refused, "The same line could be selected twice");
}

TEST_CASE(replacements_respect_owned_aliases_in_each_module)
{
    const auto image = original();
    auto project = mapping(image);
    const auto section = std::ranges::find(project.sections, ".data", &LogicalSection::name);
    need(section != project.sections.end(), "Fixture needs a data section");
    project.modules = {{"m1", "First", "first.obj", "modules/m1.toml"}, {"m2", "Second", "second.obj", "modules/m2.toml"}};
    project.contributions = {{"one", "m1", section->id, Rva{0x2000}, 4, SectionKind::Data, 4},
                             {"two", "m1", section->id, Rva{0x2010}, 4, SectionKind::Data, 4}};
    project.symbols = {symbol("one_id", "first_data", 0x2000, SymbolKind::Data, 4),
                       symbol("two_id", "second_data", 0x2010, SymbolKind::Data, 4)};
    project.symbols[0].contribution_id = "one";
    project.symbols[1].contribution_id = "two";
    project.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"aliases_source", "Observed names", image.sha256(), "2"}}},
        {"aliases/observations.csv", {"id", "symbol", "name", "source", "record"},
            {{"first_alias", "one_id", "own_alias", "aliases_source", "1"},
             {"second_alias", "two_id", "another_alias", "aliases_source", "2"}}}};
    const auto collision = parse_names_list("0x402000,another_alias\n");
    for (const auto* module : {"m1", "m2"}) {
        project.contributions[1].module_id = module;
        const auto plan = review_names_list(project, image, collision);
        need(!at_line(plan, 1).replacement_available && at_line(plan, 1).reason.find("second_data") != std::string::npos
             && at_line(plan, 1).reason.find("observed alias") != std::string::npos, "A replacement hid an owned alias");
    }
    need(plan_names_list(project, image, collision, {}, nullptr, true).counts.renamed == 1, "Legacy ticked mode changed its policy");
    const auto own = review_names_list(project, image, parse_names_list("0x402000,own_alias\n"));
    const std::array<std::size_t, 1> selected{1};
    apply_names_list(project, select_names_list_replacements(own, selected));
    need(project.symbols[0].id == "one_id" && project.symbols[0].name == "own_alias", "A symbol couldn't promote its own alias");
}

TEST_CASE(replacement_review_uses_mapped_geometry_and_preserves_material_duplicates)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols.push_back(symbol("small", "small_data", 0x2000, SymbolKind::Data, 4));
    project.symbols.push_back(symbol("in_code", "code_data", names_function(0), SymbolKind::Data));
    const auto review = review_names_list(project, image, parse_names_list("0x402000,better_small,16\n0x402008,independent\n"));
    need(at_line(review, 1).replacement_available && at_line(review, 1).size == 4 && review.counts.added == 1,
         "The ignored CSV size displaced a pending addition or was shown as the stored size");
    const std::array<std::size_t, 1> selected{1};
    for (const auto replace : {false, true}) {
        auto copy = project;
        const auto plan = replace ? select_names_list_replacements(review, selected) : review;
        apply_names_list(copy, plan);
        need(named(copy, "independent") && copy.symbols[0].size == 4
             && copy.symbols[0].name == (replace ? "better_small" : "small_data"), "Selection changed geometry or ordinary addition");
    }

    const auto prefix = va(names_function(0)) + ",better_code_data,";
    for (const auto& other : {prefix + "function,code_data\n", prefix + ",old_elsewhere\n"}) {
        const auto correct = prefix + ",code_data\n";
        for (const auto& rows : {correct + other, other + correct}) {
            const auto duplicate = review_names_list(project, image, parse_names_list("address,name,kind,current\n" + rows));
            need(duplicate.empty() && duplicate.counts.skipped == 2
                 && at_line(duplicate, 2).reason.find("same address") != std::string::npos
                 && at_line(duplicate, 3).reason.find("same address") != std::string::npos,
                 "Incompatible kind or current-name expectations depended on duplicate order");
        }
    }
    const auto invalid = review_names_list(project, image, parse_names_list("0x402000,invalid\xef\xbb\xbf" "text\n"));
    need(invalid.empty() && !at_line(invalid, 1).replacement_available && at_line(invalid, 1).reason.find("cannot be stored") != std::string::npos,
         "A name the typed editor cannot store was marked eligible");
}

TEST_CASE(names_each_bad_row_and_keeps_the_good_ones)
{
    const std::string text = "address,name,size,kind\n"
                             "0x401200,_good\n"
                             "0x40120G,_bad_hex\n"
                             "0x401210\n"
                             "0x401220,\n"
                             "0x401230,_a,1,data,extra\n"
                             "0x401240,_b,ten\n"
                             "0x401250,_c,4,code\n"
                             "0x401260,_d,0,data\n"
                             ",_no_address\n"
                             "0x401270,\"unterminated\n"
                             "0x401280,\"line\nbreak\"\n"
                             "0x401290,_after\n"
                             "0x4012a0,\xff\xfe\n"
                             "0xffffffffffffffffff,_huge\n";
    const auto file = parse_names_list(text);
    std::map<std::size_t, std::string> reasons;
    for (const auto& r : file.rejected) reasons[r.line] = r.reason;
    const auto has = [&](std::size_t line, std::string_view part) {
        const auto found = reasons.find(line);
        need(found != reasons.end(), "Line " + std::to_string(line) + " was not rejected");
        need(found->second.find(part) != std::string::npos,
             "Line " + std::to_string(line) + " gave the reason: " + found->second);
    };
    has(3, "not a hex number");
    has(4, "no name");
    has(5, "no name");
    has(6, "5 fields");
    has(7, "not a number");
    has(8, "function or data");
    has(9, "more than 0");
    has(10, "no address");
    has(11, "quote");
    has(12, "quote");
    has(15, "UTF-8");
    has(16, "too large");
    std::vector<std::string> good;
    for (const auto& row : file.rows) good.push_back(row.name);
    need(good == std::vector<std::string>{"_good", "_after"},
         "A good row was dropped, or a quoted line break joined two lines into a name");
    need(file.rejected.size() == 13, "Not every bad row was reported: " + std::to_string(file.rejected.size()));
    bool threw = false;
    try { (void)parse_names_list("address,label\n0x401200,_x\n"); } catch (const ValidationError&) { threw = true; }
    need(threw, "A header with unknown columns was taken as a row or ignored");
    threw = false;
    try { (void)parse_names_list("0x401200,_a\n0x401210,_b\n", {64, 1}); } catch (const ValidationError&) { threw = true; }
    need(threw, "The row limit did not stop a file over it");
}

TEST_CASE(merges_by_address_and_names_every_conflict)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols = {
        symbol("known", "_known", names_function(0), SymbolKind::Function),
        symbol("other", "_other", names_function(1), SymbolKind::Function),
        symbol("elsewhere", "_elsewhere", names_function(2), SymbolKind::Function),
        symbol("unsized", "_unsized", testing::names_data, SymbolKind::Data),
        symbol("sized", "_sized", testing::names_data + 0x10, SymbolKind::Data, 8),
        symbol("table", "_table", testing::names_data + 0x40, SymbolKind::Data, 0x20),
        symbol("mangled", "?run@@YAXXZ", names_function(3), SymbolKind::Function),
    };
    const std::string text =
        va(names_function(0)) + ",_known\n"                                // 1 unchanged
        + va(names_function(1)) + ",_renamed\n"                            // 2 another name there
        + va(names_function(4)) + ",_elsewhere\n"                          // 3 name used elsewhere
        + va(testing::names_data) + ",_unsized,4\n"                        // 4 size added
        + va(testing::names_data + 0x10) + ",_sized,16\n"                  // 5 another size
        + va(testing::names_data + 0x44) + ",_inner\n"                     // 6 inside _table
        + va(names_function(5)) + ",_twice_a\n"                            // 7 two rows, one address
        + va(names_function(5)) + ",_twice_b\n"                            // 8
        + va(names_function(6)) + ",_same\n"                               // 9 one name, two addresses
        + va(names_function(7)) + ",_same\n"                               // 10
        + va(names_function(8)) + ",_fresh,0x40\n"                         // 11 added, size ignored
        + va(testing::names_bss) + ",_counter,4\n"                         // 12 added data
        + va(names_function(3)) + ",void __cdecl run(void)\n"              // 13 a demangled spelling
        + va(names_function(9)) + ",\"std::map<int, int>::find\"\n"        // 14 added as written
        + va(testing::names_data + 0x80) + ",_flag,4,function\n"           // 15 skipped: not code
        + "nonsense\n";                                                    // 16 rejected
    const auto plan = plan_names_list(project, image, parse_names_list(text), "names.csv");
    need(!plan.empty(), "A list that fits would change nothing");
    need(at_line(plan, 1).outcome == NamesListOutcome::Unchanged, "A name already there was not left as it is");
    const auto& renamed = at_line(plan, 2);
    need(renamed.outcome == NamesListOutcome::Skip && renamed.reason.find("_other") != std::string::npos,
         "A different name at an address was not shown: " + renamed.reason);
    const auto& elsewhere = at_line(plan, 3);
    need(elsewhere.outcome == NamesListOutcome::Skip && elsewhere.reason.find(va(names_function(2))) != std::string::npos,
         "A name used at another address was not shown: " + elsewhere.reason);
    need(at_line(plan, 4).outcome == NamesListOutcome::AddSize && at_line(plan, 4).symbol == "unsized"
             && at_line(plan, 4).size == 4,
         "A missing data size was not added");
    need(at_line(plan, 5).outcome == NamesListOutcome::Skip && at_line(plan, 5).reason.find("8") != std::string::npos,
         "A different data size was not shown: " + at_line(plan, 5).reason);
    need(at_line(plan, 6).outcome == NamesListOutcome::Skip && at_line(plan, 6).reason.find("_table") != std::string::npos,
         "An address inside a symbol was not shown: " + at_line(plan, 6).reason);
    for (const auto line : {7, 8, 9, 10})
        need(at_line(plan, line).outcome == NamesListOutcome::Skip, "Rows that collide in the list were applied");
    need(at_line(plan, 7).reason.find("8") != std::string::npos, "A repeated address did not name the other line");
    need(at_line(plan, 11).outcome == NamesListOutcome::Add && at_line(plan, 11).kind == SymbolKind::Function
             && !at_line(plan, 11).size,
         "A function's size was stored, or the kind was not found from the section");
    need(plan.counts.function_sizes_ignored == 1 && !plan.warnings.empty(), "The ignored function size was not said");
    need(at_line(plan, 12).outcome == NamesListOutcome::Add && at_line(plan, 12).kind == SymbolKind::Data
             && at_line(plan, 12).size == 4,
         "A data row in .bss was not added with its size");
    need(at_line(plan, 13).outcome == NamesListOutcome::Skip
             && at_line(plan, 13).reason.find("?run@@YAXXZ") != std::string::npos,
         "A demangled spelling was taken as the same symbol");
    need(at_line(plan, 14).outcome == NamesListOutcome::Add, "A name with a comma and spaces was not added");
    need(at_line(plan, 15).outcome == NamesListOutcome::Skip && at_line(plan, 15).reason.find(".data") != std::string::npos,
         "A function row in a data section was not skipped with its section: " + at_line(plan, 15).reason);
    need(at_line(plan, 16).outcome == NamesListOutcome::Skip, "A rejected line was not listed");
    need(plan.counts.added == 3 && plan.counts.unchanged == 1 && plan.counts.sizes_added == 1
             && plan.counts.skipped == 11,
         "Counts are wrong: added " + std::to_string(plan.counts.added) + ", skipped "
             + std::to_string(plan.counts.skipped));
    auto draft = project;
    apply_names_list(draft, plan);
    need(named(draft, "std::map<int, int>::find") && named(draft, "_fresh") && !named(draft, "_fresh")->size
             && named(draft, "_counter")->size == 4 && named(draft, "_unsized")->size == 4,
         "The names were not written as the plan said");
    need(named(draft, "_fresh")->contribution_id.empty() && named(draft, "_fresh")->binding == SymbolBinding::External,
         "An added name is not an ownerless external symbol");
    need(named(draft, "_other") && !named(draft, "_renamed") && named(draft, "_sized")->size == 8,
         "Existing work was overwritten");
    need(named(draft, "_fresh")->provenance == plan.source_id + ":11", "Provenance does not name the line");
}

std::string all_text(const NamesListPlan& plan)
{
    std::string all;
    for (const auto& e : plan.entries) all += e.reason + "\n";
    for (const auto& w : plan.warnings) all += w + "\n";
    return all;
}

// Tool exports often hold a header label or an extern segment past the image: those rows are skipped, not the list.
TEST_CASE(skips_each_row_that_does_not_fit_the_original)
{
    const auto image = original();
    const auto project = mapping(image);
    std::string text;
    for (unsigned i = 0; i < 5; ++i) text += va(names_function(i)) + ",_f" + std::to_string(i) + "\n";
    text += names_hex(testing::names_base) + ",__ImageBase\n";                                  // 6 in no section
    text += "0x1200,_rva\n";                                                                    // 7 an RVA
    text += names_hex(testing::names_base + testing::names_image_size) + ",_past\n";            // 8 past the end
    text += va(testing::names_bss) + ",_code,,function\n";                                      // 9 not code
    text += std::to_string(testing::names_base + names_function(6)) + ",_decimal\n";            // 10 written in decimal
    const auto plan = plan_names_list(project, image, parse_names_list(text));
    need(plan.counts.added == 5 && plan.counts.skipped == 5 && !plan.empty(),
         "Rows outside the original did not leave the good rows to add: added " + std::to_string(plan.counts.added));
    const auto says = [&](std::size_t line, std::string_view part) {
        const auto& entry = at_line(plan, line);
        need(entry.outcome == NamesListOutcome::Skip && entry.reason.find(part) != std::string::npos,
             "Line " + std::to_string(line) + " was not skipped with '" + std::string(part) + "': " + entry.reason);
    };
    says(6, "no section");
    says(7, "below the image base");
    says(8, "past the end");
    says(9, "executable");
    says(10, "decimal");
    says(10, va(names_function(6)));
    const auto all = all_text(plan);
    need(all.find("RVA") != std::string::npos && all.find("decimal") != std::string::npos,
         "No note says that addresses are virtual addresses in hex: " + all);
    auto copy = project;
    apply_names_list(copy, plan);
    need(copy.symbols.size() == 5, "The rows that fit were not added");
}

std::vector<std::byte> exporting_image()
{
    using namespace testing;
    auto bytes = names_list_image();
    // 25 exported addresses and 25 pushed as an immediate operand at unaligned offsets; none is called.
    constexpr std::uint32_t exports = names_data + 0x100, table = exports + 0x40;
    const auto data = [](std::uint32_t rva) { return std::size_t{rva - names_data + 0x600}; };
    const auto text = [](std::uint32_t rva) { return std::size_t{rva - names_text + 0x200}; };
    put32(bytes, SyntheticPe::optional + 96, exports);
    put32(bytes, SyntheticPe::optional + 100, 0x40 + 4 * 25);
    put32(bytes, data(exports) + 20, 25);
    put32(bytes, data(exports) + 28, table);
    for (unsigned i = 0; i < 25; ++i) {
        put32(bytes, data(table + 4 * i), names_function(i) + 2);
        const auto push = 0x1100 + 8 * i + 1;
        bytes.at(text(push)) = std::byte{0x68};
        put32(bytes, text(push) + 1, names_base + names_function(i) + 1);
    }
    return bytes;
}

// A list for another executable names addresses that nothing calls or stores. That is a warning that
// names the lines; applying needs the user's confirmation, and then the list applies.
TEST_CASE(asks_before_applying_a_list_whose_functions_nothing_calls)
{
    const auto image = parse_pe(exporting_image());
    const auto project = mapping(image);
    const auto list = [&](unsigned offset) {
        std::string text;
        for (unsigned i = 0; i < 25; ++i) text += va(names_function(i) + offset) + ",_r" + std::to_string(i) + "\n";
        return plan_names_list(project, image, parse_names_list(text));
    };
    for (const unsigned found : {2u, 1u}) {
        const auto plan = list(found);
        need(plan.warnings.empty() && !plan.needs_confirmation && plan.counts.added == 25 && !plan.empty(),
             std::string(found == 2 ? "Exported" : "Pushed") + " addresses were not counted as used: " + all_text(plan));
    }
    const auto doubtful = list(3);
    need(doubtful.needs_confirmation && doubtful.counts.added == 25 && !doubtful.empty(),
         "A list whose functions nothing calls was refused or not marked for confirmation");
    const auto all = all_text(doubtful);
    need(all.find("0 of 25") != std::string::npos && all.find("lines 1, 2, 3, 4, 5 and 20 more") != std::string::npos,
         "The warning does not count the addresses or name the first five lines: " + all);
    auto copy = project;
    bool threw = false;
    try { apply_names_list(copy, doubtful); } catch (const ValidationError&) { threw = true; }
    need(threw && copy.symbols.empty(), "A list that needs confirmation was applied without it");
    auto confirmed = doubtful;
    confirmed.confirmed = true;
    apply_names_list(copy, confirmed);
    need(copy.symbols.size() == 25, "A confirmed list was not applied");

    const auto plain = original();
    const auto plain_project = mapping(plain);
    std::string half;
    for (unsigned i = 0; i < 10; ++i) half += va(names_function(i)) + ",_called" + std::to_string(i) + "\n";
    for (unsigned i = 0; i < 15; ++i) half += va(names_function(i) + 1) + ",_middle" + std::to_string(i) + "\n";
    const auto warned = plan_names_list(plain_project, plain, parse_names_list(half));
    need(!warned.needs_confirmation && warned.counts.added == 25 && !warned.warnings.empty(),
         "A list with some called addresses was not just warned about");
    std::string called;
    for (unsigned i = 0; i < testing::names_functions; ++i) called += va(names_function(i)) + ",_f" + std::to_string(i) + "\n";
    const auto fine = plan_names_list(plain_project, plain, parse_names_list(called));
    need(!fine.needs_confirmation && fine.warnings.empty() && fine.counts.added == testing::names_functions,
         "A list whose functions are all called was not accepted");
}

TEST_CASE(a_size_that_wraps_or_covers_a_symbol_is_skipped)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols = {
        symbol("b", "_b", testing::names_data + 4, SymbolKind::Data),
        symbol("a", "_a", testing::names_data + 0x40, SymbolKind::Data),
        symbol("c", "_c", testing::names_data + 0x100, SymbolKind::Data),
        symbol("d", "_d", testing::names_data + 0x104, SymbolKind::Data),
    };
    const std::string text =
        va(testing::names_bss) + ",_wrap,0xffffffffffffffff,data\n"        // 1 the size wraps
        + va(testing::names_bss + 0x10) + ",_wrap2,0xfffffffffffff000\n"   // 2
        + va(testing::names_data) + ",_cover,16\n"                         // 3 covers _b
        + va(testing::names_data + 0x40) + ",_a,16\n"                      // 4 size for _a
        + va(testing::names_data + 0x44) + ",_new\n"                       // 5 inside _a's new size
        + va(testing::names_data + 0x100) + ",_c,8\n"                      // 6 the size would cover _d
        + va(testing::names_data + 0x80) + ",_fits,8\n";                   // 7
    const auto plan = plan_names_list(project, image, parse_names_list(text));
    const auto skipped = [&](std::size_t line, std::string_view part) {
        const auto& entry = at_line(plan, line);
        need(entry.outcome == NamesListOutcome::Skip && entry.reason.find(part) != std::string::npos,
             "Line " + std::to_string(line) + " was not skipped with '" + std::string(part) + "': " + entry.reason);
    };
    skipped(1, "past the end");
    skipped(2, "past the end");
    skipped(3, "_b");
    skipped(6, "_d");
    need(!(at_line(plan, 4).outcome == NamesListOutcome::AddSize && at_line(plan, 5).outcome == NamesListOutcome::Add),
         "A name was added inside a size added in the same list");
    need(at_line(plan, 7).outcome == NamesListOutcome::Add, "A size that covers nothing was not added");
    auto copy = project;
    apply_names_list(copy, plan);
    for (const auto& s : copy.symbols)
        need(!s.size || *s.size < 0x10000, "A wrapped size was stored for " + s.name);
    need(!named(copy, "_c")->size && !named(copy, "_cover"), "A size that covers a symbol was stored");
}

TEST_CASE(refuses_a_file_that_is_not_comma_separated_utf8_text)
{
    const auto refused = [](std::string_view text, std::initializer_list<std::string_view> parts) {
        try { (void)parse_names_list(text); }
        catch (const ValidationError& error) {
            const std::string what = error.what();
            for (const auto part : parts)
                need(what.find(part) != std::string::npos, "The refusal does not say '" + std::string(part) + "': " + what);
            return;
        }
        need(false, "The file was read as a names list: " + std::string(text.substr(0, 40)));
    };
    using namespace std::string_view_literals;
    refused("\xff\xfe" "0\0x\0" "4\0,\0_\0a\0\n\0"sv, {"UTF-16", "UTF-8"});
    refused("\xfe\xff" "\0" "0\0x"sv, {"UTF-16", "UTF-8"});
    refused("0\0x\0" "4\0,\0_\0a\0\n\0"sv, {"NUL", "UTF-8"});
    refused("address;name\n0x401200;_a\n0x401210;_b\n", {"semicolons", "commas"});
    refused("0x401200\t_a\n0x401210\t_b\n", {"tabs", "commas"});
    refused("0x401200,_a\r0x401210,_b\r0x401220,_c\r", {"CR", "LF"});
    refused("0x40120G,_a\n", {"No row", "line 1", "hex"});
    need(parse_names_list("0x401200,_a\n0x40120G,_b\n").rows.size() == 1, "One readable row was not enough");
    need(parse_names_list("# only a comment\n\n").rows.empty(), "A file of comments is an empty names list");
}

TEST_CASE(identical_rows_count_as_one)
{
    const auto image = original();
    const auto project = mapping(image);
    const std::string text =
        va(names_function(0)) + ",_f0\n"                    // 1 added
        + va(names_function(0)) + ",_f0\n"                  // 2 the same row
        + va(names_function(1)) + ",_x\n"                   // 3 two names, one address
        + va(names_function(1)) + ",_y\n"                   // 4
        + va(testing::names_bss) + ",_v,4\n"                // 5 two sizes
        + va(testing::names_bss) + ",_v,8\n"                // 6
        + va(names_function(0)) + ",_f0\n";                 // 7 the same row again
    const auto plan = plan_names_list(project, image, parse_names_list(text));
    need(at_line(plan, 1).outcome == NamesListOutcome::Add, "A row given twice was not added");
    for (const auto line : {2, 7})
        need(at_line(plan, line).outcome == NamesListOutcome::Skip && at_line(plan, line).reason.find("line 1") != std::string::npos
                 && at_line(plan, line).reason.find("neither") == std::string::npos,
             "An identical row was taken as a conflict: " + at_line(plan, line).reason);
    for (const auto line : {3, 4, 5, 6})
        need(at_line(plan, line).outcome == NamesListOutcome::Skip, "Rows that truly conflict were applied");
    need(at_line(plan, 3).reason.find("line 4") != std::string::npos && at_line(plan, 5).reason.find("line 6") != std::string::npos,
         "A conflict does not name the other line");
    need(plan.counts.added == 1, "Counts are wrong: added " + std::to_string(plan.counts.added));
}

// Tools may write one placeholder name for every unnamed item, or one address for many names.
TEST_CASE(one_name_or_address_on_many_rows_stays_linear)
{
    const auto image = original();
    const auto project = mapping(image);
    const auto timed = [&](bool shared) {
        std::string text;
        for (unsigned i = 0; i < 50'000; ++i)
            text += va(testing::names_bss + i) + "," + (shared ? std::string("?") : "_n" + std::to_string(i)) + "\n";
        for (unsigned i = 0; i < 50'000; ++i)
            text += va(shared ? testing::names_bss + 0x10000 : testing::names_bss + 0x10000 + i) + ",_a" + std::to_string(i) + "\n";
        const auto start = std::chrono::steady_clock::now();
        const auto plan = plan_names_list(project, image, parse_names_list(text));
        const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        if (shared) {
            need(plan.counts.added == 0 && plan.counts.skipped == 100'000, "Shared names or addresses were added");
            need(plan.entries[0].reason.find("lines 2, 3, 4, 5, 6 and 49994 more") != std::string::npos,
                 "The reason does not name five lines and a count: " + plan.entries[0].reason);
        }
        return seconds;
    };
    const auto distinct = timed(false), shared = timed(true);
    std::cout << "names list 100,000 distinct rows: " << distinct << " s; 100,000 rows on one name or address: " << shared << " s\n";
    need(shared < 10 * distinct + 1, "Shared names or addresses took " + std::to_string(shared) + " s");
}

TEST_CASE(a_binding_column_adds_statics)
{
    const auto image = original();
    auto project = mapping(image);
    const auto text = "address,name,binding\n" + va(names_function(0)) + ",_first,local\n" + va(names_function(1)) + ",_second,External\n"
        + va(names_function(2)) + ",_third,\n" + va(names_function(3)) + ",_fourth,static\n";
    const auto file = parse_names_list(text);
    need(file.rejected.size() == 1 && file.rejected[0].reason.find("external or local") != std::string::npos, "A binding that is not read was not refused");
    const auto plan = plan_names_list(project, image, file);
    need(names_list_report(plan).find("local  _first") != std::string::npos, "The preview does not show the binding");
    const auto external = plan_names_list(project, image, parse_names_list("address,name,binding\n" + va(names_function(0)) + ",_first,external\n"));
    const auto local = plan_names_list(project, image, parse_names_list("address,name,binding\n" + va(names_function(0)) + ",_first,local\n"));
    need(external.digest != local.digest, "The binding is not in the digest");
    apply_names_list(project, plan);
    need(named(project, "_first")->binding == SymbolBinding::Local && named(project, "_second")->binding == SymbolBinding::External
             && named(project, "_third")->binding == SymbolBinding::External, "An added name has the wrong binding");
    need(plan_names_list(project, image, file).empty(), "The same list changes something the second time");
}

TEST_CASE(an_existing_binding_changes_only_without_a_module)
{
    const auto image = original();
    auto project = mapping(image);
    project.modules = {{"m", "Module", "unit.obj", "modules/m.toml"}, {"n", "Other", "other.obj", "modules/n.toml"}};
    project.contributions = {{"code", "m", project.sections.front().id, Rva{0x1000}, 5, SectionKind::Code, 1},
                             {"more", "n", project.sections.front().id, Rva{0x1005}, 5, SectionKind::Code, 1},
                             {"own", "m", project.sections.front().id, Rva{names_function(1)}, 1, SectionKind::Code, 1}};
    project.symbols = {symbol("free", "_free", names_function(0), SymbolKind::Function), symbol("owned", "_owned", names_function(1), SymbolKind::Function),
                       symbol("shared", "_shared", names_function(2), SymbolKind::Function), symbol("one", "_one", names_function(3), SymbolKind::Function)};
    project.symbols[1].contribution_id = "own";
    project.references = {{"a", "code", Rva{0x1001}, RelocationKind::Rel32, "shared", 0, Rva{names_function(2)}},
                          {"b", "more", Rva{0x1006}, RelocationKind::Rel32, "shared", 0, Rva{names_function(2)}},
                          {"c", "own", Rva{names_function(1) + 1}, RelocationKind::Rel32, "one", 0, Rva{names_function(3)}}};
    project.contributions.back().size = 5;
    const auto header = std::string("address,name,binding\n");
    const auto plan = plan_names_list(project, image, parse_names_list(header + va(names_function(0)) + ",_free,local\n"
        + va(names_function(1)) + ",_owned,local\n" + va(names_function(2)) + ",_shared,local\n" + va(names_function(3)) + ",_one,local\n"));
    need(at_line(plan, 2).outcome == NamesListOutcome::SetBinding && plan.counts.bindings_changed == 2, "A name without a module did not change");
    need(at_line(plan, 5).outcome == NamesListOutcome::SetBinding, "A name that one module uses did not become a static: " + at_line(plan, 5).reason);
    need(at_line(plan, 3).reason.find("allocation") != std::string::npos, "The binding of an owned symbol changed: " + at_line(plan, 3).reason);
    need(at_line(plan, 4).reason.find("2 modules") != std::string::npos, "A name that two modules use became a static: " + at_line(plan, 4).reason);
    apply_names_list(project, plan);
    need(named(project, "_free")->binding == SymbolBinding::Local && named(project, "_owned")->binding == SymbolBinding::External
             && named(project, "_shared")->binding == SymbolBinding::External && named(project, "_one")->binding == SymbolBinding::Local, "The wrong bindings changed");
    const auto outside = [&] { return std::ranges::count(check_project(project, {}, &image), "external-local-symbol", &Diagnostic::code); };
    need(outside() == 0, "Check refuses a static that has no module yet");
    // An export would give the relocation to the external.
    project.symbols.push_back(symbol("same", "_one", names_function(0) + 8, SymbolKind::Function));
    need(outside() == 1, "Check accepts a relocation to a static that the link would confuse with an external");
}

// The mapping has a placeholder where the object has a static, and relocations already lead to it.
TEST_CASE(a_refused_static_does_not_stop_the_other_rows)
{
    const auto image = original();
    auto project = mapping(image);
    project.modules = {{"m", "Module", "unit.obj", "modules/m.toml"}, {"n", "Other", "other.obj", "modules/n.toml"}};
    project.contributions = {{"code", "m", project.sections.front().id, Rva{0x1000}, 5, SectionKind::Code, 1},
                             {"more", "n", project.sections.front().id, Rva{0x1005}, 5, SectionKind::Code, 1}};
    project.symbols = {symbol("one", "_tmp1", names_function(0), SymbolKind::Function), symbol("two", "_tmp2", names_function(1), SymbolKind::Function)};
    project.references = {{"a", "code", Rva{0x1001}, RelocationKind::Rel32, "two", 0, Rva{names_function(1)}},
                          {"b", "more", Rva{0x1006}, RelocationKind::Rel32, "one", 0, Rva{names_function(0)}}};
    const auto both = std::string("address,name,current,ticked,binding\n") + va(names_function(0)) + ",_helper,_tmp1,1,local\n" + va(names_function(1)) + ",_other,_tmp2,1,local\n";
    const auto applied = [&](Project draft, const std::string& text) {
        const auto plan = plan_names_list(draft, image, parse_names_list(text), {}, nullptr, true);
        apply_names_list(draft, plan);
        need(plan_names_list(draft, image, parse_names_list(text), {}, nullptr, true).counts.renamed == 0, "The preview and the change differ");
        return std::pair{plan, std::move(draft)};
    };
    const auto [plan, changed] = applied(project, both);
    need(plan.counts.renamed == 2 && named(changed, "_helper")->binding == SymbolBinding::Local && named(changed, "_other")->binding == SymbolBinding::Local,
         "A static that one module refers to was not renamed: " + names_list_report(plan));
    project.references.push_back({"c", "code", Rva{0x1000}, RelocationKind::Rel32, "one", 0, Rva{names_function(0)}});
    const auto [refused, rest] = applied(project, both);
    need(refused.counts.renamed == 1 && at_line(refused, 2).reason.find("2 modules") != std::string::npos && named(rest, "_other") && named(rest, "_tmp1"),
         "A static that two modules refer to stopped the list or was accepted: " + names_list_report(refused));
    // A new name gets the relocations that lead to its address now.
    project.symbols.clear();
    for (auto& reference : project.references) reference.target_id.clear();
    const auto [added, last] = applied(project, "address,name,binding\n" + va(names_function(0)) + ",_helper,local\n" + va(names_function(1)) + ",_other,local\n");
    need(added.counts.added == 1 && at_line(added, 2).reason.find("2 modules") != std::string::npos && named(last, "_other")->binding == SymbolBinding::Local,
         "A new static that two modules refer to was added: " + names_list_report(added));
    // Lines that can't be read are in the plan too.
    std::string unread;
    for (int n = 0; n < 5000; ++n) unread += "nothing,_bad\n";
    const auto [behind, same] = applied(project, "address,name,binding\n" + unread + va(names_function(0)) + ",_helper,local\n" + va(names_function(1)) + ",_other,local\n");
    need(behind.counts.added == 1 && at_line(behind, 5002).reason.find("2 modules") != std::string::npos && named(same, "_other")->binding == SymbolBinding::Local,
         "Lines that can't be read changed the statics behind them");
}

TEST_CASE(a_second_name_is_added_only_when_the_row_says_so)
{
    const auto image = original();
    auto project = mapping(image);
    project.symbols = {symbol("first", "_first", 0x2000, SymbolKind::Data, 8), symbol("local", "_local", 0x2010, SymbolKind::Data)};
    project.symbols[1].binding = SymbolBinding::Local;
    project.modules = {{"m", "Module", "unit.obj", "modules/m.toml"}};
    project.contributions = {{"data", "m", project.sections[1].id, Rva{0x2000}, 8, SectionKind::Data, 4}};
    project.symbols[0].contribution_id = "data";
    const auto header = std::string("address,name,kind,second_name_of\n");
    const auto plain = plan_names_list(project, image, parse_names_list(va(0x2000) + ",_second\n"));
    need(plain.empty(), "A second name was added without the column");
    const auto plan = plan_names_list(project, image, parse_names_list(header + va(0x2000) + ",_second,data,_first\n" + va(0x2010) + ",_beside,data,_local\n"
        + va(names_function(0)) + ",_new,function,\n" + va(names_function(0)) + ",_other,function,_new\n" + va(0x2020) + ",_lost,data,_first\n"));
    need(plan.counts.added == 3, "The wrong rows were added: " + names_list_report(plan));
    need(at_line(plan, 3).reason.find("static") != std::string::npos, "A static got a second name: " + at_line(plan, 3).reason);
    need(at_line(plan, 6).reason.find("no symbol with the name _first") != std::string::npos, "A second name was added at another address: " + at_line(plan, 6).reason);
    auto changed = project;
    apply_names_list(changed, plan);
    const auto* second = named(changed, "_second");
    need(second && second->contribution_id == "data" && second->size == 8 && second->rva == Rva{0x2000}, "The second name does not have the place of the first");
    need(named(changed, "_other")->rva == named(changed, "_new")->rva, "A second name of a name in the same list is elsewhere");
    need(check_project(changed, {}, &image).empty(), "Check is not clean");
    project.contributions[0].comdat = true;
    const auto comdat = plan_names_list(project, image, parse_names_list(header + va(0x2000) + ",_second,data,_first\n"));
    need(comdat.empty() && comdat.entries[0].reason.find("COMDAT") != std::string::npos, "A COMDAT allocation got two external names");
    // Its first name can be refused after both rows were read.
    const auto refused = plan_names_list(changed, image, parse_names_list("address,name,size,kind,second_name_of\n" + va(0x200c) + ",_wide,8,data,\n"
        + va(0x200c) + ",_alias,,data,_wide\n"));
    need(at_line(refused, 3).outcome == NamesListOutcome::Skip, "A second name without its first is added");
}

TEST_CASE(rows_that_older_builds_would_misread_have_their_own_record)
{
    const auto header = std::string("address,name,proposal_record,mapping_guard,binding\n");
    const auto rows = [&](std::string record) { return header + va(names_function(0)) + ",_a," + record + "," + std::string(64, 'a') + ",local\n"; };
    const auto file = parse_names_list(rows(std::string(name_record_with_binding)));
    need(file.rejected.empty() && file.rows.size() == 1 && file.rows[0].binding == SymbolBinding::Local, "The record for a static was not read");
    bool refused = false;
    try { (void)parse_names_list(rows("name-9")); } catch (const ValidationError& error) { refused = std::string(error.what()).find("unknown proposal record") != std::string::npos; }
    need(refused, "An unknown record was read");
    need(name_record_with_binding != "name", "Older builds would read the row");
}

TEST_CASE(a_header_names_and_orders_the_columns)
{
    const auto kinds = parse_names_list("address,name,kind\n0x401200,_a,function\n0x402000,_b,data\n");
    need(kinds.header && kinds.rejected.empty() && kinds.rows.size() == 2 && kinds.rows[0].kind == SymbolKind::Function
             && kinds.rows[1].kind == SymbolKind::Data && !kinds.rows[1].size,
         "The header address,name,kind was not read");
    const auto ordered = parse_names_list("Name,Kind,Address,Size\n_c,data,0x402010,8\n");
    need(ordered.rejected.empty() && ordered.rows.size() == 1 && ordered.rows[0].name == "_c"
             && ordered.rows[0].address == 0x402010 && ordered.rows[0].size == 8 && ordered.rows[0].kind == SymbolKind::Data,
         "Columns in another order were not read by their names");
    const auto refused = [](std::string_view text, std::initializer_list<std::string_view> parts) {
        try { (void)parse_names_list(text); }
        catch (const ValidationError& error) {
            const std::string what = error.what();
            for (const auto part : parts)
                need(what.find(part) != std::string::npos, "The refusal does not say '" + std::string(part) + "': " + what);
            return;
        }
        need(false, "The header was accepted: " + std::string(text));
    };
    refused("address,name,name\n0x401200,_a,_b\n", {"name", "twice"});
    refused("address,size\n0x401200,4\n", {"name"});
    const auto wide = parse_names_list("address,name,kind\n0x401200,_a,function,4\n0x401210,_b\n");
    need(wide.rows.size() == 1 && wide.rejected.size() == 1 && wide.rejected[0].reason.find("3 columns") != std::string::npos,
         "A row with more fields than the header names was not rejected plainly");
    const auto headerless = parse_names_list("0x401200,_a,function\n0x401210,_b\n");
    need(headerless.rejected.size() == 1 && headerless.rejected[0].reason.find("address,name,,kind") != std::string::npos,
         "A kind in the size column gave no hint: "
             + (headerless.rejected.empty() ? std::string() : headerless.rejected[0].reason));
}

TEST_CASE(a_header_column_that_is_not_read_is_ignored_and_named)
{
    const auto image = original();
    const auto project = mapping(image);
    const auto file = parse_names_list("address,name,comment\n" + va(names_function(0)) + ",_a,entry\n");
    need(file.header && file.rejected.empty() && file.rows.size() == 1 && file.rows[0].name == "_a"
             && file.rows[0].address == testing::names_base + names_function(0),
         "A header with a column that is not read did not leave the rows readable");
    const auto plan = plan_names_list(project, image, file);
    need(plan.counts.added == 1, "The row beside an ignored column was not added");
    const auto report = names_list_report(plan);
    need(report.find("\"comment\"") != std::string::npos && report.find("ignored") != std::string::npos,
         "The preview does not name the ignored column: " + report);
    // A header may start with a column that is not read.
    const auto first = parse_names_list("id,address,name\n1," + va(names_function(1)) + ",_b\n");
    need(first.header && first.rejected.empty() && first.rows.size() == 1 && first.rows[0].name == "_b",
         "A header that starts with an ignored column was read as a row");
    // Many ignored columns are named a few at a time.
    std::string header = "address,name";
    for (unsigned i = 0; i < 12; ++i) header += ",extra" + std::to_string(i);
    const auto wide = plan_names_list(project, image, parse_names_list(header + "\n" + va(names_function(2)) + ",_c\n"));
    const auto all = all_text(wide);
    need(all.find("\"extra0\"") != std::string::npos && all.find("\"extra5\"") == std::string::npos
             && all.find("7 more") != std::string::npos,
         "Twelve ignored columns were not named as five and a count: " + all);
    // Address and name are still needed.
    bool threw = false;
    try { (void)parse_names_list("address,comment\n0x401200,x\n"); } catch (const ValidationError&) { threw = true; }
    need(threw, "A header without a name column was accepted");
}

TEST_CASE(an_address_that_is_also_a_decimal_address_in_the_original_is_named)
{
    // A .bss large enough that 4198400 read as hex (0x4198400) is in it, while read as decimal it is 0x401000 in .text.
    auto bytes = testing::names_list_image();
    constexpr std::uint32_t big = 0x3e00000;
    testing::put_section(bytes, 2, ".bss", testing::names_bss, big, 0, 0, 0xc0000080);
    testing::put32(bytes, testing::SyntheticPe::optional + 56, testing::names_bss + big);
    const auto image = parse_pe(bytes);
    const auto project = mapping(image);
    std::string text;
    for (unsigned i = 0; i < 30; ++i) text += std::to_string(4198400 + i) + ",_d" + std::to_string(i) + "\n";
    const auto plan = plan_names_list(project, image, parse_names_list(text));
    // The documented reading stays: hex.
    need(plan.counts.added == 30 && at_line(plan, 1).address == 0x4198400, "The hex reading of the address was not kept");
    const auto all = all_text(plan);
    need(all.find("30 rows") != std::string::npos && all.find("4198400") != std::string::npos
             && all.find("0x4198400") != std::string::npos && all.find("0x401000") != std::string::npos,
         "No warning gives both readings: " + all);
    // Five rows are shown, then a count.
    need(all.find("4198405") == std::string::npos && all.find("25 more") != std::string::npos,
         "The warning was not bounded: " + all);
    // An address that is hex only gives no such warning.
    const auto plain = plan_names_list(project, image, parse_names_list(va(names_function(0)) + ",_f\n"));
    need(all_text(plain).find("decimal") == std::string::npos, "A hex address was said to be decimal: " + all_text(plain));
}

TEST_CASE(applies_as_one_undo_step_and_twice_changes_nothing)
{
    const test::TempDir directory("diffzilla-names-list");
    const auto image = original();
    save_project_new(mapping(image), directory.path() / "project");
    const auto snapshot = load_project_snapshot(directory.path() / "project");
    std::string text;
    for (unsigned i = 0; i < testing::names_functions; ++i) text += va(names_function(i)) + ",_f" + std::to_string(i) + "\n";
    for (unsigned i = 0; i < 2000; ++i) text += va(testing::names_bss + 4 * i) + ",_v" + std::to_string(i) + ",4\n";
    const auto file = parse_names_list(text);
    ProjectEditor editor(snapshot);
    const auto plan = plan_names_list(editor.draft(), image, file, "names.csv");
    need(plan.counts.added == 2032, "Not every row was planned");
    need(apply_names_list(editor, plan, "Add names from names.csv"), "Nothing was applied");
    need(editor.undo_labels().size() == 1, "More than 1,024 names did not apply as one undo step");
    need(editor.draft().symbols.size() == 2032, "Not every name was added");
    const auto again = plan_names_list(editor.draft(), image, file, "names.csv");
    need(again.empty() && again.counts.unchanged == 2032 && !apply_names_list(editor, again, "Again"),
         "Applying the same list twice changed something");
    need(editor.undo_labels().size() == 1, "A second apply added an undo step");
    need(again.digest != plan.digest, "The digest does not follow what applying would do");
    need(plan_names_list(snapshot.project(), image, file, "names.csv").digest == plan.digest,
         "The same list on the same mapping gave another digest");
    const auto changes = prepare_project_changes(snapshot, editor.draft(), "Add names");
    const auto saved = commit_project_changes(snapshot, changes);
    const auto reopened = load_project_snapshot(directory.path() / "project");
    need(reopened.project().symbols.size() == 2032 && named(reopened.project(), "_v1999")->size == 4,
         "The saved names did not load back");
    need(plan_names_list(reopened.project(), image, file, "names.csv").empty(), "A saved list applied again would change something");
    need(editor.undo(), "The names could not be undone");
    need(editor.draft().symbols.empty(), "Undo did not remove every added name");
    (void)saved;
}

std::string executable(const std::vector<std::byte>& debug)
{
    auto bytes = testing::names_list_image();
    bytes.insert(bytes.end(), debug.begin(), debug.end());
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::vector<std::byte> bytes_of(std::string_view text)
{
    const auto bytes = std::as_bytes(std::span(text));
    return {bytes.begin(), bytes.end()};
}

template <class Work> void refused_for(std::string_view reason, Work work)
{
    std::string message = "accepted";
    try { work(); } catch (const ValidationError& error) { message = error.what(); }
    need(message.find(reason) != message.npos, "Expected \"" + std::string(reason) + "\", got: " + message);
}

TEST_CASE(reads_names_from_watcom_debug_information)
{
    // Segment 2 is .data with .bss, which the image has as two sections at the same distance.
    const auto text = executable(testing::watcom_debug_block({"C:\\src\\a.cpp", "lib"}, {
        {names_function(0) - 0x1000, 1, 0, 4, "W?first$n()v"},
        {names_function(1) - 0x1000, 1, 1, 5, "second_"},
        {0x10, 2, 0, 2, "_table"},
        {0x1010, 2, 0, 0, "_buffer"},
        {0x9876, 0, 1, 0, "_absolute"},
        {0x10, 3, 1, 2, "_nowhere"},
        {0x30000, 2, 1, 2, "_past"},
        {0x20, 2, 1, 2, ""},
        {0x20, 2, 1, 2, "bad\nname"},
        {0x20, 2, 1, 2, "bad\xff"}}));
    const auto file = parse_names_list(text);
    const auto image = parse_pe(bytes_of(text));
    need(file.image_sha256 == image.sha256() && file.sha256 == image.sha256() && file.lines == 10, "Wrong executable identity");
    need(file.rows.size() == 4 && file.rows[0].line == 1 && file.rows[0].name == "W?first$n()v" &&
             file.rows[0].address == testing::names_base + names_function(0) && file.rows[0].kind == SymbolKind::Function &&
             file.rows[2].address == testing::names_base + 0x2010 && file.rows[2].kind == SymbolKind::Data &&
             file.rows[3].address == testing::names_base + 0x3010 && !file.rows[3].kind,
         "Debug symbols became wrong rows");
    need(!file.rows[0].binding && file.rows[1].binding == SymbolBinding::Local && !file.rows[2].binding, "The linker's mark for a static was lost");
    need(file.rejected.size() == 6 && file.rejected[0].line == 5 && file.rejected[0].reason.find("in no section") != std::string::npos &&
             file.rejected[3].reason.find("no name") != std::string::npos && file.rejected[4].reason.find("printable") != std::string::npos &&
             file.rejected[5].reason.find("printable") != std::string::npos,
         "Unusable debug symbols were not reported");
    auto project = mapping(image);
    const auto plan = plan_names_list(project, image, file, "names.exe");
    need(plan.counts.added == 4 && plan.counts.skipped == 6, "The executable's names were not planned");
    apply_names_list(project, plan);
    need(named(project, "second_") && named(project, "second_")->kind == SymbolKind::Function &&
             named(project, "second_")->binding == SymbolBinding::Local && named(project, "_table")->binding == SymbolBinding::External &&
             named(project, "_buffer")->rva == Rva{0x3010},
         "The executable's names were not added");
    need(plan_names_list(project, image, file, "names.exe").empty(), "Reading the names again changes the mapping");
    // The linker marks its import jumps as data. In code they are functions all the same.
    const auto jumps = executable(testing::watcom_debug_block({"a"}, {{names_function(2) - 0x1000, 1, 0, 2, "_jump"}, {0x20, 2, 0, 2, "_table"}}));
    const auto jump_image = parse_pe(bytes_of(jumps));
    const auto jump_file = parse_names_list(jumps);
    need(!jump_file.rows[0].kind && jump_file.rows[1].kind == SymbolKind::Data, "A data mark in code was believed, or lost in data");
    auto jump_project = mapping(jump_image);
    apply_names_list(jump_project, plan_names_list(jump_project, jump_image, jump_file));
    need(named(jump_project, "_jump")->kind == SymbolKind::Function && named(jump_project, "_table")->kind == SymbolKind::Data,
         "An import jump was added as data");
    // Addresses are only right for the executable that has the names.
    const auto other = original();
    refused_for("another executable", [&] { (void)plan_names_list(mapping(other), other, file); });
}

TEST_CASE(reads_names_from_the_dwarf_that_wlink_writes)
{
    // Offsets count from the first section, across all of them.
    const auto text = executable(testing::watcom_dwarf_block("a.cpp", {
        {names_function(0) - 0x1000, true, "W?first$n()v"}, {0x1010, false, "_table"}, {0x2010, false, "_buffer", true}, {0x800, true, "_gap"}}));
    const auto file = parse_names_list(text);
    need(file.rows.size() == 3 && file.rows[0].address == testing::names_base + names_function(0) &&
             file.rows[0].kind == SymbolKind::Function && file.rows[1].address == testing::names_base + 0x2010 &&
             file.rows[1].kind == SymbolKind::Data && file.rows[2].address == testing::names_base + 0x3010,
         "WLINK's DWARF gave wrong rows");
    need(!file.rows[1].binding && file.rows[2].binding == SymbolBinding::Local, "A static in WLINK's DWARF was lost");
    need(file.rejected.size() == 1 && file.rejected[0].line == 4, "A name between two sections was accepted");
    // A compiler's DWARF has other kinds of entry.
    refused_for("compiler wrote", [] {
        (void)parse_names_list(executable(testing::watcom_dwarf_block("a.cpp", {}, std::string_view("\x01\x11\x01\x03\x08\x13\x0b\0\0", 9))));
    });
}

TEST_CASE(refuses_damaged_watcom_debug_information)
{
    refused_for("no Watcom debug information", [] { (void)parse_names_list(executable({})); });
    for (const auto signature : {"LE", "NE"}) {
        auto dos = executable({});
        dos.replace(testing::SyntheticPe::pe, 2, signature);
        refused_for("DOS and 16-bit", [&] { (void)parse_names_list(dos); });
    }
    refused_for("DOS and 16-bit", [] { (void)parse_names_list(std::string("MZ\0\0", 4)); });
    refused_for("no name with an address", [] { (void)parse_names_list(executable(testing::watcom_debug_block({"a"}, {}))); });
    const auto good = testing::watcom_debug_block({"a.cpp", "b.cpp"}, {{0x200, 1, 1, 4, "_one"}, {0x210, 1, 0, 4, "_two"}});
    const auto read = [](std::span<const std::byte> bytes) { return watcom::read_debug_info(bytes, 100); };
    const auto info = read(good);
    need(!info.flat && info.modules == std::vector<std::string>{"a.cpp", "b.cpp"} && info.symbols.size() == 2 &&
             info.symbols[0].module == 1 && info.symbols[0].code && !info.symbols[0].data,
         "Debug information was read wrongly");
    const auto changed = [&](std::size_t at, std::uint32_t value, unsigned width) {
        auto bytes = good;
        for (unsigned n = 0; n < width; ++n) bytes.at(at + n) = static_cast<std::byte>(value >> (n * 8));
        return bytes;
    };
    constexpr auto section = testing::watcom_tables;
    const auto end = good.size();
    refused_for("version 3.0", [&] { (void)read(changed(end - 12, 4, 1)); });
    refused_for("size in its trailer", [&] { (void)read(changed(end - 4, static_cast<std::uint32_t>(end + 1), 4)); });
    refused_for("size in its trailer", [&] { (void)read(changed(end - 4, 20, 4)); });
    refused_for("size in its trailer", [&] { (void)read(changed(end - 8, 0xffffffff, 4)); });
    refused_for("tables outside", [&] { (void)read(changed(section, 0, 4)); });
    refused_for("tables outside", [&] { (void)read(changed(section + 4, 0xfffffff0, 4)); });
    refused_for("tables outside", [&] { (void)read(changed(section + 12, 0x7fffffff, 4)); });
    refused_for("overlays", [&] { (void)read(changed(section + 16, 1, 2)); });
    refused_for("ends too early", [&] { (void)read(changed(testing::watcom_modules + 20, 200, 1)); });
    const auto symbols = testing::watcom_modules + 2 * 26;
    refused_for("does not list", [&] { (void)read(changed(symbols + 6, 2, 2)); });
    refused_for("both code and data", [&] { (void)read(changed(symbols + 8, 6, 1)); });
    refused_for("ends too early", [&] { (void)read(changed(symbols + 9, 255, 1)); });
    refused_for("too many symbols", [&] { (void)watcom::read_debug_info(good, 1); });
    refused_for("the file has none", [&] { (void)read(std::span(good).first(5)); });

    const auto dwarf = testing::watcom_dwarf_block("a.cpp", {{0x200, true, "_one"}, {0x1010, false, "_two"}});
    need(read(dwarf).flat && read(dwarf).symbols.size() == 2, "WLINK's DWARF was read wrongly");
    refused_for("too many symbols", [&] { (void)watcom::read_debug_info(dwarf, 1); });
    // The linker writes one table with its four kinds of entry. More would cost memory for every module.
    const auto tables = [&](std::string_view abbreviations, const std::vector<std::uint32_t>& offsets) {
        return read(testing::watcom_dwarf_block("a.cpp", {}, abbreviations, offsets));
    };
    need(tables(testing::wlink_abbreviations, {0, 0, 0}).modules.size() == 3, "Modules that share a table were refused");
    refused_for("DWARF information is damaged", [&] { (void)tables(testing::wlink_abbreviations, {0, 7}); });
    refused_for("DWARF information is damaged", [&] {
        (void)tables(std::string(testing::wlink_abbreviations) + std::string("\x05\x11\x01\x03\x08\0\0", 7), {0});
    });
    // Every damaged byte is refused or read, in both forms.
    for (const auto& whole : {good, dwarf})
        for (std::size_t at = 0; at < whole.size(); ++at)
            for (const auto value : {0x00, 0x7f, 0xff}) {
                auto bytes = whole;
                bytes[at] = static_cast<std::byte>(value);
                try { (void)read(bytes); } catch (const ValidationError&) {}
                try { (void)read(std::span(whole).subspan(at)); } catch (const ValidationError&) {}
            }
    std::stop_source stop;
    stop.request_stop();
    const NativeTaskControl control{stop.get_token(), {}, {}};
    bool cancelled = false;
    try { (void)watcom::read_debug_info(good, 100, &control); } catch (const TaskCancelled&) { cancelled = true; }
    need(cancelled, "Reading ignored a cancelled task");
    cancelled = false;
    try { (void)parse_names_list(executable(good), {}, &control); } catch (const TaskCancelled&) { cancelled = true; }
    need(cancelled, "Importing the names of an executable ignored a cancelled task");
}

TEST_CASE(stays_linear_on_large_lists)
{
    const auto image = original();
    const auto timed = [&](unsigned count) {
        std::string text;
        text.reserve(count * 32);
        for (unsigned i = 0; i < count; ++i) text += va(testing::names_bss + i) + ",_v" + std::to_string(i) + "\n";
        // As many symbols already in the mapping, without addresses, so every row is added beside them.
        auto project = mapping(image);
        for (unsigned i = 0; i < count; ++i) {
            auto existing = symbol("s" + std::to_string(i), "_s" + std::to_string(i), 0, SymbolKind::Data);
            existing.rva.reset();
            project.symbols.push_back(std::move(existing));
        }
        const auto start = std::chrono::steady_clock::now();
        const auto plan = plan_names_list(project, image, parse_names_list(text));
        apply_names_list(project, plan);
        const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        need(plan.counts.added == count && project.symbols.size() == 2 * std::size_t{count},
             "Every row should be added beside the existing symbols");
        return seconds;
    };
    const auto small = timed(10'000), large = timed(100'000);
    std::cout << "names list 10,000 rows on 10,000 symbols: " << small << " s; 100,000 on 100,000: " << large << " s\n";
    need(large < 60, "100,000 rows took " + std::to_string(large) + " s");
}
} // namespace

int main(int argc, char** argv) { return ::diffzilla::test::run(argc, argv); }
