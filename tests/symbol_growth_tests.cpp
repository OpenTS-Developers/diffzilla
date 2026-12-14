#include "diffzilla/allocation.hpp"
#include "diffzilla/annotations.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/symbol_growth.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <string_view>
#include "test_case.hpp"

namespace {

using namespace diffzilla;
using ::diffzilla::test::require;

template<class T> const T* find(const std::vector<T>& values, std::string_view id)
{
    const auto found = std::ranges::find(values, id, &T::id);
    return found == values.end() ? nullptr : &*found;
}

// One data section: _first owns a, b owns no symbol, _second owns c, then a gap and
// an allocation of another module.
Project fixture()
{
    Project project;
    project.id = "project";
    project.name = "Growth fixture";
    project.image = {"image", "fixture.exe", std::string(64, 'a'), 0x400000, 0x4000};
    project.sections = {{"data", ".data", Rva{0x2000}, 0x2100}, {"rdata", ".rdata", Rva{0x2100}, 0x2200}};
    project.modules = {{"main", "Main", "main.obj", "modules/main.toml"},
                       {"other", "Other", "other.obj", "modules/other.toml"}};
    project.contributions = {
        {"a", "main", "data", Rva{0x2000}, 4, SectionKind::Data, 4},
        {"b", "main", "data", Rva{0x2004}, 8, SectionKind::Data, 4},
        {"c", "main", "data", Rva{0x200c}, 4, SectionKind::Data, 4},
        {"d", "other", "data", Rva{0x2020}, 8, SectionKind::Data, 4},
        {"e", "main", "data", Rva{0x20f0}, 0x10, SectionKind::Data, 4},
        {"f", "main", "rdata", Rva{0x2100}, 0x10, SectionKind::ReadOnlyData, 4}};
    project.symbols = {
        {"first", "_first", {}, "a", Rva{0x2000}, SymbolBinding::External, SymbolKind::Data},
        {"second", "_second", {}, "c", Rva{0x200c}, SymbolBinding::External, SymbolKind::Data, 4},
        {"last", "_last", {}, "e", Rva{0x20f0}, SymbolBinding::External, SymbolKind::Data, 0x10}};
    validate_structure(project);
    return project;
}

const MergeOperation* merge_at(const SymbolGrowth& growth, std::size_t index)
{
    return index < growth.operations.size() ? std::get_if<MergeOperation>(&growth.operations[index].data()) : nullptr;
}
const ResizeOperation* resize_at(const SymbolGrowth& growth, std::size_t index)
{
    return index < growth.operations.size() ? std::get_if<ResizeOperation>(&growth.operations[index].data()) : nullptr;
}

void a_size_that_fits_needs_nothing()
{
    const auto project = fixture();
    const auto growth = plan_symbol_growth(project, "first", 4);
    require(growth.allocated && growth.operations.empty() && !growth.blocker && growth.grown == 0, "A fitting size planned growth");
    require(symbol_growth_text(growth).empty(), "A fitting size reported growth");
}

void merges_a_whole_free_allocation()
{
    auto project = fixture();
    const auto growth = plan_symbol_growth(project, "first", 12);
    require(!growth.blocker && growth.operations.size() == 1, "Whole allocation was not planned as one step");
    const auto* merge = merge_at(growth, 0);
    require(merge && merge->id == "a" && merge->next_id == "b", "Whole allocation was not merged");
    require(growth.grown == 8 && symbol_growth_text(growth) == "The allocation grew by 8 bytes to fit the symbol.",
            "Growth text was wrong: " + symbol_growth_text(growth));
    apply_symbol_growth(project, growth);
    require(find(project.contributions, "b") == nullptr && find(project.contributions, "a")->size == 12,
            "Merge did not take the free allocation");
}

void moves_the_boundary_of_a_partly_taken_allocation()
{
    auto project = fixture();
    const auto growth = plan_symbol_growth(project, "first", 6);
    require(!growth.blocker && growth.operations.size() == 2, "Partial take was not two resizes");
    const auto* next = resize_at(growth, 0);
    const auto* owner = resize_at(growth, 1);
    require(next && next->id == "b" && next->start == Rva{0x2006} && !next->end, "Next allocation did not give up its start");
    require(owner && owner->id == "a" && owner->end == 0x2006u, "Owner did not grow to the new boundary");
    apply_symbol_growth(project, growth);
    require(find(project.contributions, "a")->size == 6 && find(project.contributions, "b")->rva == Rva{0x2006}
            && find(project.contributions, "b")->size == 6, "Boundary did not move");
}

void grows_over_a_gap()
{
    auto project = fixture();
    const auto growth = plan_symbol_growth(project, "second", 0x10);
    require(!growth.blocker && growth.operations.size() == 1, "Gap growth was not one resize");
    const auto* owner = resize_at(growth, 0);
    require(owner && owner->id == "c" && owner->end == 0x201cu && !owner->start, "Gap growth resized the wrong end");
    apply_symbol_growth(project, growth);
    require(find(project.contributions, "c")->size == 0x10, "Gap growth did not apply");
}

void refuses_bytes_a_symbol_owns()
{
    const auto project = fixture();
    const auto growth = plan_symbol_growth(project, "first", 0x10);
    require(growth.blocker && growth.operations.empty(), "Symbol bytes were taken");
    require(growth.blocker->reason == "The 4 bytes at VA 0x40200c belong to _second." && growth.blocker->id == "second"
            && growth.blocker->rva == Rva{0x200c}, "Symbol refusal was wrong: " + growth.blocker->reason);
    require(growth.end == 0x200c, "Refusal did not report how far growth reaches");
}

void refuses_another_module()
{
    const auto project = fixture();
    const auto growth = plan_symbol_growth(project, "second", 0x18);
    require(growth.blocker && growth.blocker->reason == "The 4 bytes at VA 0x402020 belong to module Other.",
            "Module refusal was wrong");
}

void refuses_the_section_end()
{
    const auto project = fixture();
    const auto growth = plan_symbol_growth(project, "last", 0x14);
    require(growth.blocker && growth.blocker->reason.starts_with("The symbol would run past the end of section .data"),
            "Section end was crossed");
    const auto limit = symbol_growth_limit(project, "last");
    require(limit.end == 0x2100 && limit.blocker && limit.blocker->name == ".data", "Section limit was wrong");
}

void refuses_reference_fields_and_targets()
{
    auto project = fixture();
    project.references = {{"field", "b", Rva{0x2008}, RelocationKind::Dir32, "second", 0, Rva{0x200c}}};
    auto growth = plan_symbol_growth(project, "first", 12);
    require(growth.blocker && growth.blocker->reason == "A reference field at VA 0x402008 is in the way.", "Field was taken");
    require(growth.end == 0x2008, "Field refusal reached the wrong end");

    project.references = {{"anchor", "c", Rva{0x200c}, RelocationKind::Dir32, "anchor:b", 4, Rva{0x2008}}};
    growth = plan_symbol_growth(project, "first", 6);
    require(growth.blocker && growth.blocker->reason.find("points into the allocation at VA 0x402004") != std::string::npos,
            "A reference to the taken allocation was ignored");

    project.references = {{"into-gap", "c", Rva{0x200c}, RelocationKind::Dir32, "", 0, Rva{0x2014}}};
    growth = plan_symbol_growth(project, "second", 0x10);
    require(growth.blocker && growth.blocker->reason == "A reference at VA 0x40200c points to VA 0x402014.",
            "An unbound reference into the gap was ignored");

    // A pointer past the end of another symbol lands in the gap through its addend; its binding does not change.
    project.references = {{"past-end", "c", Rva{0x200c}, RelocationKind::Dir32, "first", 0x14, Rva{0x2014}}};
    growth = plan_symbol_growth(project, "second", 0x10);
    require(!growth.blocker, "A reference bound elsewhere refused the growth");

    // A reference to the growing symbol itself is no obstacle.
    project.references = {{"self", "c", Rva{0x200c}, RelocationKind::Dir32, "first", 8, Rva{0x2008}}};
    growth = plan_symbol_growth(project, "first", 0x0c);
    require(!growth.blocker, "A reference to the symbol itself refused its growth");
}

// One claim row: id, section, start, end, owner, candidate owner, content, reason, replica group and slot.
void add_claim(Project& project, std::vector<std::string> row)
{
    const auto& schema = metadata_schema(MetadataKind::Claim);
    project.extra_tables.push_back({std::string(schema.default_path), schema.header, {std::move(row)}});
}

// An owned claim on the bytes stops growth, which never takes its bytes.
void refuses_claimed_bytes()
{
    auto project = fixture();
    add_claim(project, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2018), "module:main", "", "zero-bss",
                        "Unknown bytes", "", ""});
    const auto growth = plan_symbol_growth(project, "second", 0x10);
    require(growth.blocker && growth.operations.empty() && growth.end == 0x2014, "Claimed bytes were taken");
    require(growth.blocker->reason == "The 4 bytes at VA 0x402014 are in claim gap-claim at VA [0x402014, 0x402018). "
                                      "Split the claim or remove it in the same batch, before this edit."
            && growth.blocker->id == "gap-claim" && growth.blocker->rva == Rva{0x2014}, "Claim refusal was wrong: " + growth.blocker->reason);
    // Bytes before the claim still grow.
    require(!plan_symbol_growth(project, "second", 8).blocker, "A claim after the new end refused the growth");
    const auto limit = symbol_growth_limit(project, "second");
    require(limit.end == 0x2014 && limit.blocker && limit.blocker->name == "gap-claim", "The limit did not stop at the claim");
}

// A claim with no owner, no other module as its candidate and no replica group, that lies entirely inside the
// grown bytes, is removed with its grades, and a claim origin row gives the symbol, the claim and its range.
void takes_a_whole_unowned_claim()
{
    for (const std::string candidate : {"", "module:main"}) {
        auto project = fixture();
        add_claim(project, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2018), "", candidate, "zero-bss",
                            "Unknown bytes", "", ""});
        const auto& grades = metadata_schema(MetadataKind::Grade);
        Grade grade{"grade:gap", GradeSubject::Claim, "gap-claim", GradeAxis::Identity, EvidenceGrade::Inferred, "Seen in a scan"};
        project.extra_tables.push_back({std::string(grades.default_path), grades.header, {grade_row(grade)}});
        const auto growth = plan_symbol_growth(project, "second", 0x10);
        require(!growth.blocker && growth.grown == 12, "A whole unowned claim stopped growth");
        require(growth.claims.size() == 1 && growth.claims[0].id == "gap-claim" && growth.claims[0].start == Rva{0x2014}
                && growth.claims[0].end == 0x2018, "The removed claim was not listed");
        require(growth.operations.size() == 3, "The plan was not a removal, an origin and a resize");
        const auto* removal = std::get_if<ClaimOperation>(&growth.operations[0].data());
        const auto* origin = std::get_if<MetadataOperation>(&growth.operations[1].data());
        require(removal && removal->id == "gap-claim" && removal->mode == EditMode::Remove, "The claim was not removed first");
        require(origin && origin->kind == MetadataKind::ClaimOrigin && origin->mode == EditMode::Add
                && origin->fields.at("symbol") == "second" && origin->fields.at("former_claim") == "gap-claim"
                && origin->fields.at("start") == std::to_string(0x2014) && origin->fields.at("end") == std::to_string(0x2018)
                && origin->fields.at("reason") == "Unknown bytes", "The claim origin was wrong");
        require(resize_at(growth, 2) && resize_at(growth, 2)->id == "c" && resize_at(growth, 2)->end == 0x201cu,
                "The allocation did not grow over the claim");
        require(symbol_growth_text(growth) == "The allocation grew by 12 bytes to fit the symbol. Claim gap-claim at VA "
                                              "[0x402014, 0x402018) is removed: the symbol takes all its bytes.",
                "Growth text was wrong: " + symbol_growth_text(growth));
        apply_symbol_growth(project, growth);
        require(project_claims(project).empty() && project_grades(project).empty(), "The claim or its grade was kept");
        const auto origins = project_claim_origins(project);
        require(origins.size() == 1 && origins[0].symbol == "second" && origins[0].former_claim == "gap-claim"
                && origins[0].start == Rva{0x2014} && origins[0].end == 0x2018 && origins[0].reason == "Unknown bytes",
                "The claim origin row was not written");
        require(find(project.contributions, "c")->size == 0x10, "The allocation did not grow");
        // The limit passes over it and lists it.
        auto again = fixture();
        add_claim(again, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2018), "", candidate, "zero-bss",
                          "Unknown bytes", "", ""});
        const auto limit = symbol_growth_limit(again, "second");
        require(limit.end == 0x2020 && limit.claims.size() == 1 && limit.operations.empty(), "The limit stopped at the claim");
    }
}

// An owned claim, one with another module as its candidate, one in a replica group, and one only partly inside the
// grown bytes all stop growth with the claim refusal.
void claims_growth_cannot_take_still_block()
{
    const auto reason = [](std::string_view range, std::string_view count) {
        return "The " + std::string(count) + " at VA 0x402014 are in claim gap-claim at VA " + std::string(range)
            + ". Split the claim or remove it in the same batch, before this edit.";
    };
    for (const auto& [owner, candidate, group, slot] : std::initializer_list<std::array<const char*, 4>>{
             {"module:main", "", "", ""}, {"", "module:other", "", ""}, {"", "", "group", "slot"}}) {
        auto project = fixture();
        add_claim(project, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2018), owner, candidate, "zero-bss",
                            "Unknown bytes", group, slot});
        const auto growth = plan_symbol_growth(project, "second", 0x10);
        require(growth.blocker && growth.blocker->reason == reason("[0x402014, 0x402018)", "4 bytes") && growth.claims.empty()
                && growth.operations.empty(), "A claim growth may not take was taken");
    }
    // The new end falls inside the claim.
    auto project = fixture();
    add_claim(project, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2020), "", "", "zero-bss", "Unknown bytes", "", ""});
    auto growth = plan_symbol_growth(project, "second", 0x10);
    require(growth.blocker && growth.blocker->reason == reason("[0x402014, 0x40201c)", "8 bytes") && growth.claims.empty()
            && growth.operations.empty(), "A claim partly inside the growth was taken: "
            + (growth.blocker ? growth.blocker->reason : std::string()));
    // Another blocker ends the limit inside the claim, so the limit stops at the claim.
    project = fixture();
    add_claim(project, {"gap-claim", "data", std::to_string(0x2014), std::to_string(0x201c), "", "", "zero-bss", "Unknown bytes", "", ""});
    project.references = {{"field", "c", Rva{0x2018}, RelocationKind::Dir32, "first", 0, Rva{0x2000}}};
    const auto limit = symbol_growth_limit(project, "second");
    require(limit.end == 0x2014 && limit.blocker && limit.blocker->name == "gap-claim" && limit.claims.empty(),
            "A limit that ends inside the claim passed over it");
}

void limit_reports_the_first_blocker()
{
    const auto project = fixture();
    const auto limit = symbol_growth_limit(project, "first");
    require(limit.allocated && limit.end == 0x200c && limit.operations.empty(), "Limit was wrong");
    require(limit.blocker && limit.blocker->name == "_second", "Limit did not report its blocker");
    const auto open = symbol_growth_limit(project, "second");
    require(open.end == 0x2020 && open.blocker && open.blocker->name == "Other", "Gap limit was wrong");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"a_size_that_fits_needs_nothing", a_size_that_fits_needs_nothing},
        {"merges_a_whole_free_allocation", merges_a_whole_free_allocation},
        {"moves_the_boundary_of_a_partly_taken_allocation", moves_the_boundary_of_a_partly_taken_allocation},
        {"grows_over_a_gap", grows_over_a_gap},
        {"refuses_bytes_a_symbol_owns", refuses_bytes_a_symbol_owns},
        {"refuses_another_module", refuses_another_module},
        {"refuses_the_section_end", refuses_the_section_end},
        {"refuses_reference_fields_and_targets", refuses_reference_fields_and_targets},
        {"refuses_claimed_bytes", refuses_claimed_bytes},
        {"takes_a_whole_unowned_claim", takes_a_whole_unowned_claim},
        {"claims_growth_cannot_take_still_block", claims_growth_cannot_take_still_block},
        {"limit_reports_the_first_blocker", limit_reports_the_first_blocker},
    });
}
