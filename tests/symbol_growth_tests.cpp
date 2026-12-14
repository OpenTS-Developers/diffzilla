#include "diffzilla/allocation.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/symbol_growth.hpp"

#include <algorithm>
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

// An unidentified claim on the bytes stops growth, which never takes a claim's bytes itself.
void refuses_claimed_bytes()
{
    auto project = fixture();
    const auto& schema = metadata_schema(MetadataKind::Claim);
    project.extra_tables.push_back({std::string(schema.default_path), schema.header,
        {{"gap-claim", "data", std::to_string(0x2014), std::to_string(0x2018), "", "", "zero-bss", "Unknown bytes", "", ""}}});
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
        {"limit_reports_the_first_blocker", limit_reports_the_first_blocker},
    });
}
