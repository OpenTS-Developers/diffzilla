#include "diffzilla/allocation.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/reference.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <functional>
#include <iostream>
#include <optional>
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

template<class T> const T& record(const std::vector<T>& values, std::string_view id)
{
    const auto found = std::ranges::find(values, id, &T::id);
    require(found != values.end(), "missing record " + std::string(id));
    return *found;
}

template<class T> bool has(const std::vector<T>& values, std::string_view id)
{
    return std::ranges::find(values, id, &T::id) != values.end();
}

struct Temporary {
    fs::path path;
    Temporary()
    {
        path = fs::temp_directory_path() / ("diffzilla-allocation-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
        require(fs::create_directory(path), "temporary directory collision");
    }
    ~Temporary()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

const std::vector<std::string>& row_of(const Project& project, std::string_view prefix, std::string_view id)
{
    for (const auto& table : project.extra_tables) {
        if (!table.path.starts_with(prefix)) continue;
        for (const auto& row : table.rows) if (!row.empty() && row[0] == id) return row;
    }
    throw std::runtime_error("missing auxiliary row " + std::string(id));
}

Project fixture()
{
    Project project;
    project.id = "project";
    project.name = "Allocation fixture";
    project.image = {"image", "fixture.exe", std::string(64, 'a'), 0x400000, 0x4000};
    project.sections = {{"text", ".text", Rva{0x1000}, 0x1200},
                        {"data", ".data", Rva{0x2000}, 0x2200},
                        {"rdata", ".rdata", Rva{0x3000}, 0x3100}};
    project.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                       {"other", "Other", "other.obj", "modules/other.toml"},
                       {"spare", "Spare", "spare.obj", "modules/spare.toml"}};
    project.contributions = {
        {"c-code", "main", "text", Rva{0x1000}, 0x40, SectionKind::Code, 4},
        {"c-tail", "main", "text", Rva{0x1100}, 0x20, SectionKind::Code, 4},
        {"c-array", "main", "data", Rva{0x2000}, 0x40, SectionKind::Data, 16},
        {"c-next", "other", "data", Rva{0x2040}, 0x10, SectionKind::Data, 4}};
    project.symbols = {
        {"s-entry", "_entry", {}, "c-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function},
        {"s-mid", "_mid", {}, "c-code", Rva{0x1020}, SymbolBinding::Local, SymbolKind::Function},
        {"s-tail", "_tail", {}, "c-tail", Rva{0x1100}, SymbolBinding::External, SymbolKind::Function},
        {"s-array", "_array", {}, "c-array", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data},
        {"s-array-end", "_array_end", {}, "c-array", Rva{0x2040}, SymbolBinding::External, SymbolKind::Data}};
    project.references = {
        {"r-array", "c-code", Rva{0x1004}, RelocationKind::Dir32, "s-array", 0, Rva{0x2000}},
        {"r-anchor", "c-code", Rva{0x1024}, RelocationKind::Dir32, "anchor:c-next", 0, Rva{0x2040}},
        {"r-tail", "c-code", Rva{0x1030}, RelocationKind::Dir32, "s-tail", 0, Rva{0x1100}}};
    project.diagnostics = {{Severity::Warning, "note", "c-tail", "main", "Retained allocation note"},
                           {Severity::Warning, "module-note", {}, "spare", "Retained module note"}};
    project.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "fixture.json", std::string(64, 'a'), "8"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
         {{"e-tail", "legacy-contribution", "c-tail", "source", "1", "flags=0x60000020"},
          {"e-symbol", "legacy-name-row", "s-tail", "source", "2", "0x401100"}}},
        {"aliases/idrange-00000000-100000000.csv", {"id", "symbol", "name", "source", "record"},
         {{"a-mid", "s-mid", "mid_label", "source", "3"}}},
        {"ranges/idrange-00000000-100000000.csv",
         {"id", "module", "section", "start", "end", "locked", "source", "record"},
         {{"g-main", "main", "text", "0x1000", "0x1200", "true", "source", "4"}}}};
    validate_structure(project);
    return project;
}

// The conflict gate judges a finished group, so every test states its baseline.
struct Gate {
    AllocationConflicts before;
    explicit Gate(const Project& project) : before(allocation_conflicts(project)) {}
    void accepts(const Project& after, std::vector<StableId> deliberate = {}) const
    {
        check_allocation_conflicts(before, after, deliberate);
    }
};

void creates_allocations_in_gaps()
{
    auto project = fixture();
    const Gate gate(project);
    const auto expected = fresh_id(project, "contribution", "text:0x1040");
    require(fresh_id(project, "contribution", "text:0x1040") == expected, "identities are not deterministic");
    const auto id = create_contribution(project, {{}, "main", "text", Rva{0x1040}, 0xc0, SectionKind::Code});
    require(id == expected, "creation did not use its derived identity");
    const auto& created = record(project.contributions, id);
    require(created.size == 0xc0 && created.kind == SectionKind::Code && !created.alignment
            && !created.comdat && created.provenance.empty(), "creation invented record values");
    validate_structure(project);
    gate.accepts(project);
    require(std::ranges::none_of(check_project(project), [](const Diagnostic& d) { return d.severity == Severity::Error; }),
            "a gap-filling allocation reported an error");
    require(fresh_id(project, "contribution", "text:0x1040") != expected, "a taken identity was reused");

    rejects([&] { (void)create_contribution(project, {{}, "missing", "text", Rva{0x3000}, 8, SectionKind::Data}); },
            "no module has the identity missing");
    rejects([&] { (void)create_contribution(project, {{}, "main", "missing", Rva{0x3000}, 8, SectionKind::Data}); },
            "no logical section has the identity missing");
    rejects([&] { (void)create_contribution(project, {{}, "main", "rdata", Rva{0x3000}, 0, SectionKind::Data}); },
            "at least one byte");
    rejects([&] { (void)create_contribution(project, {"c-code", "main", "rdata", Rva{0x3000}, 8, SectionKind::Data}); },
            "already in use");
}

void the_gate_judges_a_finished_group()
{
    auto project = fixture();
    const Gate gate(project);
    const auto overlap = create_contribution(project, {{}, "main", "data", Rva{0x2020}, 8, SectionKind::Data});
    rejects([&] { gate.accepts(project); }, "would overlap");
    gate.accepts(project, {overlap});
    require(std::ranges::any_of(check_project(project), [&](const Diagnostic& d) {
        return d.code == "overlapping-contributions"
            && (d.entity_id == overlap || d.message.find(overlap) != std::string::npos);
    }), "a deliberate overlap is not reported by check");

    auto crossing = fixture();
    const Gate crossing_gate(crossing);
    const auto outside = create_contribution(crossing, {{}, "main", "rdata", Rva{0x30f0}, 0x20, SectionKind::Data});
    rejects([&] { crossing_gate.accepts(crossing); }, "would cross its logical section");
    crossing_gate.accepts(crossing, {outside});

    // Growing an allocation over a neighbor it removes in the same group is allowed.
    auto grouped = fixture();
    const Gate grouped_gate(grouped);
    auto grown = record(grouped.contributions, "c-array");
    grown.size = 0x50;
    update_contribution(grouped, grown);
    rejects([&] { grouped_gate.accepts(grouped); }, "would overlap c-next");
    std::erase_if(grouped.references, [](const ProjectReference& r) { return r.id == "r-anchor"; });
    remove_contribution(grouped, "c-next");
    grouped_gate.accepts(grouped);

    // An inherited conflict stays the caller's business and blocks nothing else.
    auto inherited = fixture();
    inherited.contributions.push_back({"c-known", "main", "data", Rva{0x2010}, 0x10, SectionKind::Data, 4});
    const Gate inherited_gate(inherited);
    (void)create_contribution(inherited, {{}, "main", "rdata", Rva{0x3000}, 0x10, SectionKind::Data});
    inherited_gate.accepts(inherited);
}

void changes_an_allocation_within_its_records()
{
    auto project = fixture();
    auto moved = record(project.contributions, "c-tail");
    moved.module_id = "other";
    moved.kind = SectionKind::ReadOnlyData;
    moved.alignment = 16;
    moved.size = 0x40;
    update_contribution(project, moved);
    const auto& stored = record(project.contributions, "c-tail");
    require(stored.module_id == "other" && stored.alignment == 16u && stored.size == 0x40,
            "the allocation kept its old values");
    validate_structure(project);

    auto shrunk = record(project.contributions, "c-code");
    shrunk.size = 0x10;
    rejects([&] { update_contribution(project, shrunk); }, "symbol s-mid would fall outside");
    auto without_field = record(project.contributions, "c-code");
    without_field.size = 0x24;
    rejects([&] { update_contribution(project, without_field); }, "reference field r-anchor would fall outside");
    auto empty = record(project.contributions, "c-code");
    empty.size = 0;
    rejects([&] { update_contribution(project, empty); }, "at least one byte");
    auto unknown = record(project.contributions, "c-array");
    unknown.id = "absent";
    rejects([&] { update_contribution(project, unknown); }, "no allocation has the identity absent");
    auto nowhere = record(project.contributions, "c-array");
    nowhere.module_id = "missing";
    rejects([&] { update_contribution(project, nowhere); }, "no module has the identity missing");
    require(record(project.contributions, "c-code").size == 0x40, "a refused change altered the record");
}

void splits_an_allocation_and_its_ownership()
{
    auto project = fixture();
    const Gate gate(project);
    rejects([&] { (void)split_contribution(project, {"absent", Rva{0x1020}}); }, "no allocation has the identity absent");
    rejects([&] { (void)split_contribution(project, {"c-code", Rva{0x1000}}); }, "is not inside 0x1000..0x1040");
    rejects([&] { (void)split_contribution(project, {"c-code", Rva{0x1040}}); }, "is not inside 0x1000..0x1040");
    rejects([&] { (void)split_contribution(project, {"c-code", Rva{0x1006}}); }, "straddles 0x1006");
    rejects([&] { (void)split_contribution(project, {"c-code", Rva{0x1020}, "s-mid"}); }, "already in use");

    const auto tail = split_contribution(project, {"c-code", Rva{0x1020}});
    validate_structure(project);
    gate.accepts(project);
    const auto& head = record(project.contributions, "c-code");
    const auto& moved = record(project.contributions, tail);
    require(head.rva == Rva{0x1000} && head.size == 0x20, "the head kept the whole extent");
    require(moved.rva == Rva{0x1020} && moved.size == 0x20 && moved.module_id == "main"
            && moved.section_id == "text" && moved.kind == SectionKind::Code, "the tail did not inherit its parent");
    require(!moved.alignment && moved.provenance.empty(), "the tail inherited unrecoverable values");
    require(record(project.symbols, "s-entry").contribution_id == "c-code", "the head lost its symbol");
    require(record(project.symbols, "s-mid").contribution_id == tail, "the tail did not take its symbol");
    require(record(project.references, "r-array").contribution_id == "c-code", "the head lost its reference");
    require(record(project.references, "r-anchor").contribution_id == tail, "the tail did not take its reference");
    require(record(project.references, "r-tail").contribution_id == tail, "a later reference stayed behind");
    require(std::ranges::none_of(check_project(project), [](const Diagnostic& d) { return d.severity == Severity::Error; }),
            "splitting introduced an error");

    auto crossing = fixture();
    crossing.contributions.push_back({"c-cross", "main", "data", Rva{0x21f0}, 0x20, SectionKind::Data, 4});
    rejects([&] { (void)split_contribution(crossing, {"c-cross", Rva{0x2200}}); },
            "exactly one logical section must contain");
    const auto explicit_tail = split_contribution(crossing, {"c-cross", Rva{0x2200}, "c-cross-tail", "rdata"});
    require(explicit_tail == "c-cross-tail" && record(crossing.contributions, "c-cross").size == 0x10,
            "an explicit tail section was not honored");
}

void merges_adjacent_allocations()
{
    auto project = fixture();
    const auto tail = split_contribution(project, {"c-code", Rva{0x1020}});
    project.references.push_back({"r-into-tail", "c-array", Rva{0x2010}, RelocationKind::Dir32,
                                  anchor_id(tail), 4, Rva{0x1024}});
    const auto before = project_symbol_rva(project, anchor_id(tail));
    require(before && std::int64_t{before->value} + 4 == 0x1024, "the fixture binding is wrong");

    rejects([&] { merge_contributions(project, "c-code", "c-code"); }, "merged with itself");
    rejects([&] { merge_contributions(project, "c-code", "c-array"); }, "does not start where");
    rejects([&] { merge_contributions(project, "c-array", "c-next"); }, "different modules");
    auto kinds = project;
    kinds.contributions.back().kind = SectionKind::Data;
    rejects([&] { merge_contributions(kinds, "c-code", tail); }, "different storage kinds");

    merge_contributions(project, "c-code", tail);
    validate_structure(project);
    require(!has(project.contributions, tail), "the folded allocation survived");
    require(record(project.contributions, "c-code").size == 0x40, "the merge lost bytes");
    require(record(project.contributions, "c-code").alignment == 4u, "the merge lost the head's alignment");
    require(record(project.symbols, "s-mid").contribution_id == "c-code", "the merge dropped a symbol");
    require(record(project.references, "r-anchor").contribution_id == "c-code", "the merge dropped a reference");
    const auto& rebound = record(project.references, "r-into-tail");
    require(rebound.target_id == anchor_id("c-code") && rebound.addend == 0x24,
            "the merge changed a binding's destination");
    const auto after = project_symbol_rva(project, rebound.target_id);
    require(after && std::int64_t{after->value} + rebound.addend == 0x1024, "the merged binding moved");
}

void removals_release_their_records()
{
    auto project = fixture();
    rejects([&] { remove_contribution(project, "c-tail"); }, "1 symbols still declare c-tail");
    rejects([&] { remove_symbol(project, "s-tail"); }, "1 references are bound to s-tail");
    rejects([&] { remove_contribution(project, "absent"); }, "no allocation has the identity absent");
    rejects([&] { remove_symbol(project, "absent"); }, "no symbol has the identity absent");
    rejects([&] { remove_module(project, "main"); }, "allocations still belong to main");
    rejects([&] { remove_module(project, "absent"); }, "no module has the identity absent");

    std::erase_if(project.references, [](const ProjectReference& reference) { return reference.id == "r-tail"; });
    remove_symbol(project, "s-tail");
    require(!has(project.symbols, "s-tail"), "the symbol survived");
    require(row_of(project, "evidence/", "e-symbol")[2].empty(), "the evidence row still names the symbol");
    remove_contribution(project, "c-tail");
    validate_structure(project);
    require(!has(project.contributions, "c-tail"), "the allocation survived");
    require(row_of(project, "evidence/", "e-tail")[2].empty(), "the evidence row still names the allocation");
    require(row_of(project, "evidence/", "e-tail")[5] == "flags=0x60000020", "the evidence detail was discarded");
    require(row_of(project, "aliases/", "a-mid")[1] == "s-mid", "an unrelated alias lost its symbol");
    require(std::ranges::none_of(project.diagnostics, [](const Diagnostic& d) { return d.entity_id == "c-tail"; }),
            "the stored diagnostic outlived its allocation");

    for (auto& table : project.extra_tables) {
        if (table.path.starts_with("ranges/")) {
            table.rows.push_back({"g-spare", "spare", "rdata", "0x3000", "0x3100", "false", "source", "5"});
        }
    }
    rejects([&] { remove_module(project, "spare"); },
            "1 historical mapping range still refers to spare: g-spare. It claims no bytes. Remove it or give it to "
            "another module first: in an edit request, op = \"range\" with remove = true or module = \"MODULE_ID\"; "
            "in the service, op = \"metadata\" with family = \"ranges\"");
    for (auto& table : project.extra_tables) {
        if (table.path.starts_with("ranges/")) {
            std::erase_if(table.rows, [](const std::vector<std::string>& row) { return row[0] == "g-spare"; });
        }
    }
    remove_module(project, "spare");
    require(!has(project.modules, "spare"), "the module survived");
    require(std::ranges::none_of(project.diagnostics, [](const Diagnostic& d) { return d.module_id == "spare"; }),
            "the module-scoped diagnostic survived");
    validate_structure(project);
}

// The refusal lists the first few range rows that refer to the module and counts the rest.
void module_removal_lists_its_range_rows()
{
    auto project = fixture();
    for (auto& table : project.extra_tables) {
        if (!table.path.starts_with("ranges/")) continue;
        for (int index = 1; index <= 7; ++index)
            table.rows.push_back({"g-spare-" + std::to_string(index), "spare", "rdata", "0x3000", "0x3100",
                                  index % 2 ? "true" : "false", "source", "5"});
    }
    rejects([&] { remove_module(project, "spare"); },
            "7 historical mapping ranges still refer to spare: g-spare-1, g-spare-2, g-spare-3, g-spare-4, g-spare-5 "
            "and 2 more. They claim no bytes. Remove them or give them to another module first");
    require(has(project.modules, "spare"), "A refused removal changed the modules");
}

void splits_a_logical_section()
{

    auto project = fixture();
    const Gate gate(project);
    rejects([&] { (void)split_section(project, {"absent", Rva{0x1100}}); }, "no logical section has the identity absent");
    rejects([&] { (void)split_section(project, {"text", Rva{0x1000}}); }, "is not inside 0x1000..0x1200");

    const auto tail = split_section(project, {"text", Rva{0x1100}, {}, ".text$tail"});
    validate_structure(project);
    gate.accepts(project);
    require(record(project.sections, "text").end == 0x1100, "the head kept its old extent");
    const auto& moved = record(project.sections, tail);
    require(moved.name == ".text$tail" && moved.start == Rva{0x1100} && moved.end == 0x1200, "the tail is wrong");
    require(record(project.contributions, "c-tail").section_id == tail, "the allocation did not follow the split");
    require(record(project.contributions, "c-code").section_id == "text", "an earlier allocation moved");
    require(std::ranges::is_sorted(project.sections, {}, [](const LogicalSection& s) { return s.start.value; }),
            "sections are no longer ordered by address");

    auto straddled = fixture();
    const Gate straddled_gate(straddled);
    const auto kept = split_section(straddled, {"text", Rva{0x1010}});
    require(record(straddled.sections, kept).name == ".text", "the tail lost the parent's name");
    rejects([&] { straddled_gate.accepts(straddled); }, "allocation c-code at 0x1000..0x1040 would cross");
    straddled_gate.accepts(straddled, {"c-code"});
    require(std::ranges::any_of(check_project(straddled), [](const Diagnostic& d) {
        return d.code == "logical-boundary" && d.entity_id == "c-code"; }), "the deliberate crossing is not reported");
}

void reports_gaps_and_conflicts()
{
    auto project = fixture();
    const auto gaps = allocation_gaps(project);
    const auto find = [&](std::string_view section, std::uint32_t start) {
        return std::ranges::find_if(gaps, [&](const AllocationGap& gap) {
            return !gap.conflict && gap.section_id == section && gap.start.value == start; });
    };
    require(std::ranges::count_if(gaps, [](const AllocationGap& gap) { return !gap.conflict; }) == 4,
            "wrong unowned span count");
    require(find("text", 0x1040) != gaps.end() && find("text", 0x1040)->end == 0x1100, "wrong gap between allocations");
    require(find("text", 0x1120) != gaps.end() && find("text", 0x1120)->end == 0x1200, "wrong trailing gap");
    require(find("data", 0x2050) != gaps.end() && find("data", 0x2050)->end == 0x2200, "wrong data gap");
    require(find("rdata", 0x3000) != gaps.end() && find("rdata", 0x3000)->end == 0x3100, "an empty section has no gap");
    require(std::ranges::none_of(gaps, [](const AllocationGap& gap) { return gap.conflict; }), "invented a conflict");
    require(allocation_conflicts(project).overlaps.empty(), "the fixture already conflicts");

    (void)create_contribution(project, {"c-overlap", "main", "data", Rva{0x2030}, 0x20, SectionKind::Data});
    const auto conflicted = allocation_gaps(project);
    const auto found = std::ranges::find_if(conflicted, [](const AllocationGap& gap) { return gap.conflict; });
    require(found != conflicted.end(), "the overlap is not reported");
    require(found->first_id == "c-array" && found->second_id == "c-overlap"
            && found->start == Rva{0x2030} && found->end == 0x2040, "wrong conflicting extent");
    require(std::ranges::count_if(conflicted, [](const AllocationGap& gap) { return gap.conflict; }) == 2,
            "both overlapping pairs are not reported");
    require(allocation_conflicts(project).overlaps.size() == 2, "the conflict index disagrees with the gap view");
}

// The targeted gate and the paged gap view must equal the complete gate and
// allocation_gaps on random overlap-heavy layouts and edits.
void targeted_checks_and_pages_match_the_complete_results()
{
    std::mt19937 random(0xa110c);
    const auto pick = [&](std::uint32_t n) { return static_cast<std::uint32_t>(random() % n); };
    for (unsigned round = 0; round < 3000; ++round) {
        Project before;
        before.sections = {{"s0", ".s0", Rva{0x1000}, 0x1100}, {"s1", ".s1", Rva{0x1100}, 0x1200}};
        const auto count = pick(12);
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto section = pick(2) ? std::string("s1") : std::string("s0");
            before.contributions.push_back({"c" + std::to_string(i), "m", section, Rva{0x1000 + pick(0x200)},
                                            pick(4) ? 1 + pick(0x60) : 0, SectionKind::Data});
        }
        auto after = before;
        for (auto edits = 1 + pick(3); edits; --edits) {
            switch (pick(5)) {
            case 0: after.contributions.push_back({"n" + std::to_string(round) + "-" + std::to_string(edits), "m",
                        pick(2) ? "s1" : "s0", Rva{0x1000 + pick(0x200)}, 1 + pick(0x60), SectionKind::Data}); break;
            case 1: if (!after.contributions.empty()) after.contributions[pick(static_cast<std::uint32_t>(after.contributions.size()))].rva = Rva{0x1000 + pick(0x200)}; break;
            case 2: if (!after.contributions.empty()) after.contributions[pick(static_cast<std::uint32_t>(after.contributions.size()))].size = pick(0x60); break;
            case 3: if (!after.contributions.empty()) after.contributions.erase(after.contributions.begin() + pick(static_cast<std::uint32_t>(after.contributions.size()))); break;
            default: if (!after.contributions.empty()) after.contributions[pick(static_cast<std::uint32_t>(after.contributions.size()))].section_id = pick(3) ? "s1" : "missing"; break;
            }
        }
        if (round % 7 == 0) after.sections[1].end = 0x1180;
        std::vector<StableId> deliberate;
        for (const auto& contribution : after.contributions) if (pick(6) == 0) deliberate.push_back(contribution.id);
        const auto outcome = [](const std::function<void()>& work) -> std::string {
            try { work(); return "accepted"; } catch (const ValidationError& error) { return error.what(); }
        };
        const auto complete = outcome([&] { check_allocation_conflicts(allocation_conflicts(before), after, deliberate); });
        const auto targeted = outcome([&] { check_allocation_changes(before, after, deliberate); });
        require(complete == targeted, "targeted allocation gate differs: " + complete + " / " + targeted);

        const auto all = allocation_gaps(after);
        for (const auto* section : {"", "s0", "s1"}) for (const auto conflict : {std::optional<bool>{}, std::optional{true}, std::optional{false}}) {
            std::vector<AllocationGap> expected;
            for (const auto& gap : all) if ((!*section || gap.section_id == section) && (!conflict || gap.conflict == *conflict)) expected.push_back(gap);
            const auto offset = pick(static_cast<std::uint32_t>(expected.size()) + 2);
            const auto limit = static_cast<std::size_t>(pick(6));
            const auto page = allocation_gap_page(after, {section, conflict}, offset, limit);
            require(page.total == expected.size(), "gap page total differs");
            require(page.entries.size() == (offset >= expected.size() ? 0 : std::min<std::size_t>(limit, expected.size() - offset)),
                    "gap page size differs");
            for (std::size_t i = 0; i < page.entries.size(); ++i) {
                const auto& a = page.entries[i]; const auto& b = expected[offset + i];
                require(a.section_id == b.section_id && a.start == b.start && a.end == b.end && a.conflict == b.conflict
                        && a.first_id == b.first_id && a.second_id == b.second_id, "gap page entry differs");
            }
        }
    }
}

void survives_an_edit_group()
{
    Temporary temporary;
    const auto directory = temporary.path / "project";
    save_project_new(fixture(), directory);
    ProjectEditor editor(load_project_snapshot(directory));
    const auto before = editor.draft().contributions.size();

    std::string tail;
    require(editor.apply("Split allocation", [&](Project& draft) {
        tail = split_contribution(draft, {"c-code", Rva{0x1020}});
    }), "the group changed nothing");
    require(editor.draft().contributions.size() == before + 1 && has(editor.draft().contributions, tail),
            "the split did not reach the draft");
    require(editor.is_dirty() && editor.undo_labels() == std::vector<std::string>{"Split allocation"},
            "the group is missing from history");

    rejects([&] {
        editor.apply("Refused split", [](Project& draft) { (void)split_contribution(draft, {"c-code", Rva{0x1006}}); });
    }, "straddles");
    require(editor.draft().contributions.size() == before + 1
            && editor.undo_labels() == std::vector<std::string>{"Split allocation"},
            "a refusal changed the draft or its history");

    require(editor.undo() && editor.draft().contributions.size() == before, "undo did not restore the allocations");
    require(record(editor.draft().contributions, "c-code").size == 0x40, "undo did not restore the extent");
    require(record(editor.draft().symbols, "s-mid").contribution_id == "c-code", "undo did not restore ownership");
    require(!editor.is_dirty(), "the restored draft is still dirty");

    require(editor.redo() && has(editor.draft().contributions, tail), "redo did not repeat the split");
    require(editor.apply("Remove a module", [](Project& draft) { remove_module(draft, "spare"); }),
            "a later group changed nothing");
    require(!has(editor.draft().modules, "spare"), "the module survived its removal group");
}

} // namespace

// Opt-in measurement: n fully overlapping allocations have n*(n-1)/2 pairs.
// Prints the complete and paged/targeted costs; asserts only equal results.
int overlap_timing(std::size_t n)
{
    Project project;
    project.sections = {{"s", ".s", Rva{0x1000}, 0x2000}};
    for (std::size_t i = 0; i < n; ++i)
        project.contributions.push_back({"c" + std::to_string(i), "m", "s", Rva{0x1000}, 0x100, SectionKind::Data});
    auto after = project;
    after.contributions.push_back({"added", "m", "s", Rva{0x1800}, 0x10, SectionKind::Data});
    const auto time = [](const auto& work) {
        const auto start = std::chrono::steady_clock::now();
        work();
        return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
    };
    std::size_t complete_total = 0;
    AllocationGapPage page;
    const auto gaps = time([&] { complete_total = allocation_gaps(project).size(); });
    const auto paged = time([&] { page = allocation_gap_page(project, {}, 0, 4096); });
    const auto gate = time([&] { check_allocation_conflicts(allocation_conflicts(project), after); });
    const auto targeted = time([&] { check_allocation_changes(project, after); });
    require(page.total == complete_total, "paged total differs");
    // A covering allocation plus n added small ones: every new one overlaps
    // the cover (deliberately), and none overlaps another.
    Project covered;
    covered.sections = {{"s", ".s", Rva{0x1000}, 0x1000 + 0x10 * (n + 1)}};
    covered.contributions.push_back({"cover", "m", "s", Rva{0x1000}, 0x10 * (n + 1), SectionKind::Data});
    auto imported = covered;
    for (std::size_t i = 0; i < n; ++i)
        imported.contributions.push_back({"i" + std::to_string(i), "m", "s", Rva{static_cast<std::uint32_t>(0x1000 + 0x10 * i)}, 8, SectionKind::Data});
    const auto bulk_gate = time([&] { check_allocation_conflicts(allocation_conflicts(covered), imported, {"cover"}); });
    const auto bulk_targeted = time([&] { check_allocation_changes(covered, imported, {"cover"}); });
    std::cout << "allocations " << n << " pairs " << n * (n - 1) / 2 << " gaps_ms " << gaps << " page_ms " << paged
              << " gate_ms " << gate << " targeted_ms " << targeted << " covered_gate_ms " << bulk_gate << " covered_targeted_ms " << bulk_targeted << std::endl;
    return 0;
}

// A lead moves a data symbol's first owned byte before its linkage address.
void symbol_leads_extend_owned_ranges()
{
    auto project = fixture();
    project.contributions.push_back({"c-table", "main", "rdata", Rva{0x3000}, 0x20, SectionKind::ReadOnlyData, 4});
    project.symbols.push_back({"s-vft", "??_7A", {}, "c-table", Rva{0x3014}, SymbolBinding::External, SymbolKind::Data, 8});
    auto& vft = project.symbols.back();
    vft.lead = 4;
    rejects([&] { validate_structure(project); }, "symbol-lead = 1");
    derive_format_state(project);
    validate_structure(project);
    require(vft.extent_start() == Rva{0x3010} && vft.extent_end() == 0x301c && vft.extent_size() == 12,
            "the lead did not move only the first owned byte");

    // A data address in the prefix binds to the lead's symbol with a negative addend.
    const auto binding = ReferenceBinder(project).bind(Rva{0x3010});
    require(binding && binding->target_id == "s-vft" && binding->addend == -4, "the prefix did not bind to its symbol");

    auto crossing = project;
    crossing.symbols.push_back({"s-before", "_before", {}, "c-table", Rva{0x300c}, SymbolBinding::External,
                                SymbolKind::Data, 8});
    rejects([&] { validate_structure(crossing); }, "Symbol lead overlaps s-before");
    auto function = project;
    function.symbols.back().kind = SymbolKind::Function;
    rejects([&] { validate_structure(function); }, "sized, allocated, initialized data");
    auto outside = project;
    outside.symbols.back().lead = 0x18;
    rejects([&] { validate_structure(outside); }, "crosses its contribution");

    // A cut through the range, even at the linkage address, is refused; at the first byte it moves the whole symbol.
    auto cut = project;
    rejects([&] { (void)split_contribution(cut, {"c-table", Rva{0x3012}}); }, "Cut crosses the range of s-vft");
    rejects([&] { (void)split_contribution(cut, {"c-table", Rva{0x3014}}); }, "Cut crosses the range of s-vft");
    const auto tail = split_contribution(cut, {"c-table", Rva{0x3010}});
    validate_structure(cut);
    require(record(cut.symbols, "s-vft").contribution_id == tail, "the tail did not take the whole symbol");
    auto shrunk = project;
    auto table = record(shrunk.contributions, "c-table");
    table.rva = Rva{0x3012};
    table.size = 0x0e;
    rejects([&] { update_contribution(shrunk, table); }, "would fall outside");
}

int main(int argc, char** argv)
{
    if (argc == 3 && std::string_view(argv[1]) == "--overlap-timing") return overlap_timing(std::stoul(argv[2]));
    return ::diffzilla::test::run(argc, argv, {
        {"creates_allocations_in_gaps", creates_allocations_in_gaps},
        {"the_gate_judges_a_finished_group", the_gate_judges_a_finished_group},
        {"changes_an_allocation_within_its_records", changes_an_allocation_within_its_records},
        {"splits_an_allocation_and_its_ownership", splits_an_allocation_and_its_ownership},
        {"merges_adjacent_allocations", merges_adjacent_allocations},
        {"removals_release_their_records", removals_release_their_records},
        {"module_removal_lists_its_range_rows", module_removal_lists_its_range_rows},
        {"splits_a_logical_section", splits_a_logical_section},
        {"reports_gaps_and_conflicts", reports_gaps_and_conflicts},
        {"survives_an_edit_group", survives_an_edit_group},
        {"targeted_checks_and_pages_match_the_complete_results", targeted_checks_and_pages_match_the_complete_results},
        {"symbol_leads_extend_owned_ranges", symbol_leads_extend_owned_ranges},
    });
}
