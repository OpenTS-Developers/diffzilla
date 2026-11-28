#include "diffzilla/listing.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <memory>
#include <set>
#include <tuple>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

template<class Function> void rejects(Function function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const ValidationError&) { return; }
    throw std::runtime_error("Expected query validation failure");
}

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Query fixture";
    p.image = {"image", "synthetic.exe", std::string(64, '0'), 0x400000, 0x2000};
    p.sections = {{"logical", ".all", Rva{0}, std::uint64_t{1} << 32}};
    p.modules = {{"module", "main", "main.obj", {}}, {"other-module", "other", "other.obj", {}}};
    p.contributions = {
        {"source", "module", "logical", Rva{0x200}, 0x100, SectionKind::Code},
        {"other-source", "other-module", "logical", Rva{0x600}, 0x20, SectionKind::Data},
        {"array", "module", "logical", Rva{0x1000}, 0x40, SectionKind::Data},
        {"next", "module", "logical", Rva{0x1040}, 0x20, SectionKind::Data},
        {"zero", "module", "logical", Rva{0x1040}, 0, SectionKind::Data},
        {"bss", "module", "logical", Rva{0x1800}, 0x20, SectionKind::Bss},
    };
    p.symbols = {
        {"s-next", "_next", {}, "next", Rva{0x1040}},
        {"s-end", "_end", {}, "array", Rva{0x1040}},
        {"s-array", "_array", {}, "array", Rva{0x1000}},
        {"s-alias", "_array", {}, "array", Rva{0x1000}},
        {"s-unknown", "_external", {}, {}, {}},
        {"s-high", "_high", {}, {}, Rva{0xfffffff0u}},
        {"s-low", "_low", {}, {}, Rva{0}},
    };
    p.references = {
        {"r-array-end", "source", Rva{0x200}, RelocationKind::Dir32, "s-array", 0x40, Rva{0x1040}},
        {"r-next", "source", Rva{0x204}, RelocationKind::Rel32, "s-next", 0, Rva{0x1040}},
        {"r-anchor", "source", Rva{0x208}, RelocationKind::Dir32, "anchor:array", 0x40, {}, ReferenceState::Unresolved},
        {"r-alias", "source", Rva{0x20c}, RelocationKind::Dir32, "s-alias", 0x40, {}, ReferenceState::Rejected},
        {"r-negative", "source", Rva{0x210}, RelocationKind::Dir32, "s-array", -4},
        {"r-unknown", "source", Rva{0x214}, RelocationKind::Dir32, "s-unknown", 0, Rva{0x1000}, ReferenceState::Unresolved},
        {"r-overflow", "source", Rva{0x218}, RelocationKind::Dir32, "s-high", 32},
        {"r-underflow", "source", Rva{0x21c}, RelocationKind::Dir32, "s-low", -1},
        {"r-outside", "source", Rva{0x220}, RelocationKind::Dir32, "s-array", 0x2000},
        {"r-unbound", "source", Rva{0x224}, RelocationKind::Dir32, {}, 0, Rva{0x1040}, ReferenceState::Unresolved},
        {"r-inside", "source", Rva{0x228}, RelocationKind::Dir32, "s-array", 4},
        {"r-end", "source", Rva{0x22c}, RelocationKind::Dir32, "s-end", 0},
        {"r-unowned", {}, Rva{0x230}, RelocationKind::Dir32, "s-array", 0x40, {}, ReferenceState::Rejected},
        {"r-foreign", "other-source", Rva{0x600}, RelocationKind::Dir32, "s-array", 0x40},
        {"r-misowned", "source", Rva{0x1010}, RelocationKind::Dir32, "s-array", 0},
        {"r-bss", "bss", Rva{0x1800}, RelocationKind::Dir32, "s-array", 0},
        {"r-top", "source", Rva{0xffffffffu}, RelocationKind::Dir32, "s-low", 0, {}, ReferenceState::Unresolved},
    };
    return p;
}

ReferenceQuery identity(std::string id)
{
    ReferenceQuery query;
    query.mode = ReferenceQueryMode::TargetIdentity; query.id = std::move(id);
    return query;
}

ReferenceQuery range(ReferenceQueryMode mode, std::uint32_t begin, std::uint64_t end)
{
    ReferenceQuery query;
    query.mode = mode; query.begin = Rva{begin}; query.end = end;
    return query;
}

std::vector<std::string> ids(const Listing& listing, const ReferenceQuery& query)
{
    const auto handle = listing.query_references(query);
    const auto page = listing.reference_page(handle, 0, 256);
    require(!page.next_offset, "Small fixture unexpectedly needs paging");
    std::vector<std::string> result;
    for (const auto& row : page.entries) result.push_back(row.reference.id);
    return result;
}

void identity_and_effective_addresses()
{
    const auto project = fixture();
    Listing listing(project);
    require(ids(listing, identity("s-next")) == std::vector<std::string>{"r-next"}, "Identity included equal-address anchors");
    require(ids(listing, identity("anchor:array")) == std::vector<std::string>{"r-anchor"}, "Explicit anchor identity was normalized");
    require(ids(listing, identity("s-alias")) == std::vector<std::string>{"r-alias"}, "Same-name symbol identity was merged");
    auto query = range(ReferenceQueryMode::TargetAddress, 0x1040, 0);
    require(ids(listing, query) == std::vector<std::string>{
        "r-array-end", "r-next", "r-anchor", "r-alias", "r-end", "r-unowned", "r-foreign"},
        "Resolved-address query lost one-past, alias, anchor, or saved state");
    query = identity("array"); query.mode = ReferenceQueryMode::TargetContribution;
    require(ids(listing, query) == std::vector<std::string>{
        "r-array-end", "r-anchor", "r-alias", "r-negative", "r-outside", "r-inside", "r-end",
        "r-unowned", "r-foreign", "r-misowned", "r-bss"}, "Contribution identity followed geometric target ownership");
    query = range(ReferenceQueryMode::TargetRange, 0x1000, 0x1040);
    require(ids(listing, query) == std::vector<std::string>{"r-inside", "r-misowned", "r-bss"},
        "Target range included its exclusive end or substituted observations");
    query = range(ReferenceQueryMode::TargetRange, 0x1040, 0x1040);
    require(ids(listing, query).empty(), "Empty target range was not empty");
    const auto before = listing.reference("r-array-end");
    const auto after = listing.reference_page(listing.query_references(identity("s-array"))).entries.front();
    require(before->anchor == Rva{0x1000} && after.anchor == before->anchor
        && after.intended_target == before->intended_target && after.reference.addend == 0x40
        && after.target_contribution_id == "array" && after.target_module_id == "module",
        "Reference detail and query resolution disagree");
    require(listing.references_to("array").empty() && listing.references_to("anchor:array") == std::vector<std::string>{"r-anchor"},
        "Legacy references_to exact-ID behavior changed");
    rejects([&] { (void)listing.query_references(identity("array")); });
    rejects([&] { (void)listing.query_references(identity("missing")); });
    require(listing.stats().decode_calls == 0, "Metadata queries decoded image bytes");
}

void unknown_overflow_and_outside()
{
    const auto project = fixture();
    Listing listing(project);
    require(listing.reference("r-negative")->intended_target == Rva{0xffc}, "Negative addend did not preserve signed arithmetic");
    for (const auto* id : {"r-overflow", "r-underflow"}) {
        const auto row = listing.reference(id);
        require(row->anchor && row->target_overflow && !row->intended_target && !row->target_outside_image,
            "Overflow target wrapped or became an outside-image address");
    }
    const auto unknown = listing.reference("r-unknown");
    require(!unknown->anchor && !unknown->intended_target && !unknown->target_overflow
        && unknown->reference.observed_target == Rva{0x1000}, "Unknown external target adopted its observed value");
    require(ids(listing, identity("s-unknown")) == std::vector<std::string>{"r-unknown"}, "Unknown external lost identity xrefs");
    const auto outside = listing.reference("r-outside");
    require(outside->intended_target == Rva{0x3000} && outside->target_outside_image && !outside->target_overflow,
        "Representable outside-image target was discarded");
    require(ids(listing, range(ReferenceQueryMode::TargetAddress, 0x3000, 0))
        == std::vector<std::string>{"r-outside"}, "Outside-image address is not inspectable");
    require(ids(listing, range(ReferenceQueryMode::TargetRange, 0xfffffff0u, std::uint64_t{1} << 32)).empty(),
        "Overflow target was silently clamped into a range");
    require(ids(listing, range(ReferenceQueryMode::TargetAddress, 0, 0)) == std::vector<std::string>{"r-top"},
        "Underflow target wrapped to a valid address");
    require(!listing.reference("r-unbound")->anchor, "Unbound reference acquired an anchor");
}

void source_owner_fields_and_filters()
{
    const auto project = fixture();
    Listing listing(project);
    require(ids(listing, range(ReferenceQueryMode::SourceFieldsTouching, 0x203, 0x204))
        == std::vector<std::string>{"r-array-end"}, "Field intersection lost its final byte");
    require(ids(listing, range(ReferenceQueryMode::SourceFieldsTouching, 0x204, 0x205))
        == std::vector<std::string>{"r-next"}, "Field end was treated as inclusive");
    require(ids(listing, range(ReferenceQueryMode::SourceFieldsTouching, 0xffffffffu, std::uint64_t{1} << 32))
        == std::vector<std::string>{"r-top"}, "Source field overflow wrapped its span");
    require(ids(listing, range(ReferenceQueryMode::SourceFieldsTouching, 0, 1)).empty(), "High source field wrapped to zero");
    require(ids(listing, range(ReferenceQueryMode::SourceFieldsTouching, 0x200, 0x200)).empty(), "Empty touching range is nonempty");
    auto query = identity("source"); query.mode = ReferenceQueryMode::SourceOwner;
    const auto owned = ids(listing, query);
    require(owned.size() == 14 && std::ranges::find(owned, "r-misowned") != owned.end()
        && std::ranges::find(owned, "r-top") != owned.end()
        && std::ranges::find(owned, "r-unowned") == owned.end(), "Declared-owner query substituted physical containment");
    const auto missing = listing.reference("r-unowned");
    const auto misowned = listing.reference("r-misowned");
    require(missing->source_owner_missing && missing->source_module_id.empty(), "Unowned source lost diagnostic");
    require(misowned->source_field_outside_owner && misowned->source_module_id == "module", "Misowned field was reassigned");
    query = range(ReferenceQueryMode::TargetAddress, 0x1040, 0);
    query.state = ReferenceState::Rejected;
    require(ids(listing, query) == std::vector<std::string>{"r-alias", "r-unowned"}, "State filtering hid rejected bindings");
    query.source_module_id = "module";
    require(ids(listing, query) == std::vector<std::string>{"r-alias"}, "Module filter inferred an unowned source module");
    query.state.reset(); query.source_module_id = "other-module";
    require(ids(listing, query) == std::vector<std::string>{"r-foreign"}, "Source module filter used target ownership");
    query.source_module_id = "module";
    std::size_t calls = 0;
    const auto handle = listing.query_references(query, [&](const auto& ref) { ++calls; return ref.id == "r-end"; });
    require(calls == 5 && handle.total() == 1 && listing.reference_page(handle).entries[0].reference.id == "r-end",
        "Predicate was not applied after scope filters and before totals");
}

void overlap_diagnostics()
{
    auto project = fixture();
    project.contributions[0].size = 0x10;
    project.contributions.push_back({"adjacent", "module", "logical", Rva{0x210}, 8, SectionKind::Data});
    project.references = {
        {"cross", "source", Rva{0x20e}, RelocationKind::Dir32, "s-array"},
        {"overlap-field", "source", Rva{0x209}, RelocationKind::Dir32, "s-array"},
    };
    Listing adjacent(project);
    require(adjacent.reference("cross")->source_field_outside_owner
        && !adjacent.reference("cross")->source_ownership_overlap, "Adjacent owners were called overlapping claims");
    project.contributions.push_back({"overlap", "other-module", "logical", Rva{0x208}, 4, SectionKind::Data});
    Listing overlap(project);
    require(overlap.reference("overlap-field")->source_ownership_overlap, "Partial overlapping contribution claim was missed");
    require(!overlap.reference("cross")->source_ownership_overlap, "Overlap diagnostic leaked beyond half-open overlap extent");
    require(overlap.contribution("source")->overlapping_contribution_count == 1, "Overlap count includes the owner itself or adjacency");
}

void owned_symbols_and_complete_owner_candidates()
{
    auto project = fixture();
    project.symbols.push_back({"s-owned-unknown", "_owned_unknown", {}, "array", {}});
    Listing listing(project);
    const auto handle = listing.query_owned_symbols("array");
    const auto first = listing.symbol_page(handle, 0, 2);
    require(handle.total() == 4 && first.entries[0].id == "s-alias" && first.entries[1].id == "s-array"
        && first.next_offset == std::size_t{2}, "Owned symbols merged aliases or lost stable address ordering");
    const auto last = listing.symbol_page(handle, 2, 2);
    require(last.entries[0].id == "s-end" && last.entries[1].id == "s-owned-unknown" && !last.next_offset,
        "One-past or unknown owned symbols were excluded");
    require(listing.query_owned_symbols("array", [](const auto& s) { return s.rva.has_value(); }).total() == 3,
        "Owned-symbol predicate did not affect exact total");
    require(listing.query_owners(Rva{0x103f}).total() == 1
        && listing.contribution_page(listing.query_owners(Rva{0x1040})).entries[0].id == "next"
        && listing.query_owners(Rva{0x1060}).total() == 0, "Owner containment is not half-open or includes zero-sized owner");
    for (unsigned i = 0; i < 300; ++i)
        project.contributions.push_back({"overlap-" + std::to_string(i), "module", "logical", Rva{0x1000}, 0x40, SectionKind::Data});
    Listing dense(project);
    const auto owners = dense.query_owners(Rva{0x1000});
    require(owners.total() == 301, "Owner candidates reused the 16-row annotation cap");
    const auto page = dense.contribution_page(owners, 0, 10000);
    const auto tail = dense.contribution_page(owners, *page.next_offset, 10000);
    require(page.entries.size() == 256 && tail.entries.size() == 45 && !tail.next_offset,
        "Owner candidate pages omitted overlapping claims");
    std::set<std::string> unique;
    for (const auto& c : page.entries) unique.insert(c.id);
    for (const auto& c : tail.entries) unique.insert(c.id);
    require(unique.size() == owners.total(), "Owner pages duplicated candidates");
}

void paging_fences_and_predicate_lifetime()
{
    auto project = std::make_unique<Project>(fixture());
    Listing listing(*project);
    std::size_t calls = 0;
    const auto handle = listing.query_references(identity("s-array"), [&](const auto&) { ++calls; return true; });
    const auto count = calls;
    const auto first = listing.reference_page(handle, 0, 1);
    require(listing.reference_page(handle, 0, 1).entries[0].reference.id == first.entries[0].reference.id && calls == count,
        "Reusable page recomputed its predicate");
    require(listing.reference_position(handle, "r-misowned") == std::size_t{6} && !listing.reference_position(handle, "r-next")
        && !listing.reference_position(handle, "missing"), "Prepared reference rank is incorrect");
    const auto terminal = listing.reference_page(handle, handle.total());
    require(terminal.entries.empty() && !terminal.next_offset && terminal.total == handle.total(), "Terminal page lost its count");
    rejects([&] { (void)listing.reference_page(handle, 0, 0); });
    rejects([&] { (void)listing.reference_page(handle, handle.total() + 1); });
    rejects([&] { (void)listing.reference_page({}); });
    rejects([&] { (void)listing.symbol_page(handle); });
    rejects([&] { (void)listing.reference_page(listing.query_owners(Rva{0x1000})); });
    Listing other(*project);
    rejects([&] { (void)other.reference_page(handle); });
    rejects([&] { (void)listing.query_references(identity("s-array"), [](const auto&) -> bool { throw ValidationError("predicate failure"); }); });
    require(listing.reference_page(handle, 0, 1).entries.size() == 1, "Predicate failure damaged existing handle");
    auto replacement = fixture();
    replacement.references[0] = rebind_project_reference(replacement, "r-array-end", "s-next");
    project.reset();
    listing.reset(replacement);
    require(listing.reference("r-array-end")->reference.target_id == "s-next"
        && listing.reference("r-array-end")->intended_target == Rva{0x1040}
        && listing.query_references(identity("s-next")).total() == 2
        && !listing.reference_position(listing.query_references(identity("s-array")), "r-array-end"),
        "Reset reused old identity indexes after a preserving rebind");
    rejects([&] { (void)listing.reference_page(handle); });
    rejects([&] { (void)listing.reference_position(handle, "r-array-end"); });
    require(first.entries[0].reference.target_id == "s-array" && first.entries[0].target_name == "_array",
        "Owned query page borrowed destroyed metadata");
    const auto fresh = listing.query_owned_symbols("array");
    auto invalid = replacement; invalid.symbols[0].id = "project";
    rejects([&] { listing.reset(invalid); });
    rejects([&] { (void)listing.symbol_page(fresh); });
    listing.reset(replacement);
    require(listing.query_owned_symbols("array").total() == 3, "Failed reset did not recover");
}

void invalid_queries()
{
    const auto project = fixture();
    Listing listing(project);
    rejects([&] { (void)listing.query_references(range(ReferenceQueryMode::TargetRange, 8, 7)); });
    rejects([&] { (void)listing.query_references(range(ReferenceQueryMode::SourceFieldsTouching, 0, (std::uint64_t{1} << 32) + 1)); });
    auto query = identity("s-array");
    query.source_module_id = "missing";
    rejects([&] { (void)listing.query_references(query); });
    query.source_module_id.clear(); query.state = static_cast<ReferenceState>(99);
    rejects([&] { (void)listing.query_references(query); });
    query.state.reset(); query.mode = static_cast<ReferenceQueryMode>(99);
    rejects([&] { (void)listing.query_references(query); });
    query.mode = ReferenceQueryMode::SourceOwner; query.id = "missing";
    rejects([&] { (void)listing.query_references(query); });
    rejects([&] { (void)listing.query_owned_symbols("missing"); });
    require(!listing.contribution("missing"), "Unknown contribution inspector fabricated metadata");
}

void put(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value, unsigned width = 4)
{
    for (unsigned i = 0; i < width; ++i) bytes.at(offset + i) = static_cast<std::byte>(value >> (8 * i));
}

PeImage backing_image()
{
    std::vector<std::byte> bytes(0x400, std::byte{0});
    constexpr std::uint32_t pe = 0x80, optional = pe + 24, section = optional + 224;
    put(bytes, 0, 0x5a4d, 2); put(bytes, 0x3c, pe); put(bytes, pe, 0x00004550);
    put(bytes, pe + 4, 0x14c, 2); put(bytes, pe + 6, 1, 2); put(bytes, pe + 20, 224, 2); put(bytes, pe + 22, 0x0102, 2);
    put(bytes, optional, 0x10b, 2); put(bytes, optional + 28, 0x400000);
    put(bytes, optional + 32, 0x1000); put(bytes, optional + 36, 0x200);
    put(bytes, optional + 56, 0x2000); put(bytes, optional + 60, 0x200); put(bytes, optional + 92, 16);
    put(bytes, section + 8, 0x400); put(bytes, section + 12, 0x1000);
    put(bytes, section + 16, 0x200); put(bytes, section + 20, 0x200); put(bytes, section + 36, 0xc0000040);
    bytes[0x200] = std::byte{0xaa};
    return parse_pe(std::move(bytes));
}

void contribution_summary_and_backing()
{
    const auto image = backing_image();
    auto project = fixture();
    project.image.sha256 = image.sha256();
    project.contributions.push_back({"mixed", "module", "logical", Rva{0x1100}, 0x1000, SectionKind::Bss});
    project.contributions.push_back({"outside", "module", "logical", Rva{0x3000}, 0x10, SectionKind::Data});
    Listing metadata(project);
    const auto allocation = metadata.contribution("mixed");
    require(!allocation->image_attached && !allocation->file_offset && allocation->file_backed_bytes == 0
        && allocation->virtual_zero_fill_bytes == 0 && allocation->unbacked_bytes == 0
        && allocation->outside_image_bytes == 0x100, "Missing image was presented as known unbacked bytes");
    Listing listing(project, &image);
    const auto mixed = listing.contribution("mixed");
    require(mixed->contribution.kind == SectionKind::Bss && mixed->image_attached && mixed->file_offset == 0x300u
        && mixed->file_backed_bytes == 0x100 && mixed->virtual_zero_fill_bytes == 0x200
        && mixed->unbacked_bytes == 0xc00 && mixed->outside_image_bytes == 0x100,
        "Mixed BSS source coverage conflated raw, virtual, unbacked, or outside bytes");
    require(listing.contribution("outside")->outside_image_bytes == 0x10
        && listing.contribution("outside")->unbacked_bytes == 0, "Entirely outside allocation underflowed coverage");
    const auto array = listing.contribution("array");
    require(array->module.id == "module" && array->section.id == "logical" && array->end == 0x1040
        && array->symbol_count == 3 && array->incoming.relocations == 8 && array->incoming.undecided == 1
        && array->incoming.struck_out == 2 && array->outgoing.total() == 0 && array->touching.total() == 1,
        "Contribution summary mixed declared ownership, target binding, or physical touching counts");
    require(listing.contribution("source")->outgoing.total() == 14 && listing.contribution("source")->touching.total() == 13,
        "Source summary lost malformed declared owners or unowned touching fields");
    require(listing.contribution("zero")->symbol_count == 0 && listing.contribution("zero")->touching.total() == 0
        && listing.contribution("zero")->overlapping_contribution_count == 0, "Zero-sized contribution owns bytes");
    require(listing.stats().decode_calls == 0 && image.bytes()[0x200] == std::byte{0xaa},
        "Summary decoded or mutated the original image");
}

void exact_contribution_starts_are_owned_and_reset()
{
    auto project = fixture();
    project.contributions.insert(project.contributions.begin(), {"first-marker", "module", "logical", Rva{0x1040}, 0, SectionKind::Data});
    project.contributions.insert(project.contributions.begin() + 1, {"first-nonempty", "other-module", "logical", Rva{0x1040}, 1, SectionKind::Code});
    project.contributions.push_back({"highest", "module", "logical", Rva{0xffffffffu}, 1, SectionKind::Data});
    auto changed = project; changed.contributions[1].alignment = 2;
    Listing listing(project);
    for (const auto address : {0ull, 0x1040ull, 0x1041ull, 0xffffffffull, 0x100000000ull}) {
        const auto found = std::ranges::find_if(project.contributions, [&](const auto& value) { return value.size && value.rva.value == address; });
        const auto actual = listing.contribution_starting_at(address);
        require(actual.has_value() == (found != project.contributions.end()), "exact-start presence differs from model scan");
        if (actual) require(actual->id == found->id && actual->size == found->size && actual->kind == found->kind,
                            "exact-start query changed the first nonempty record");
    }
    const auto retained = listing.contribution_starting_at(0x1040);
    listing.reset(changed);
    require(retained && retained->id == "first-nonempty" && !retained->alignment, "exact-start result retained a borrowed record");
    require(listing.contribution_starting_at(0x1040)->alignment == std::uint32_t{2}, "reset reused stale exact-start facts");
    require(listing.stats().decode_calls == 0, "metadata start lookup performed decoding");
}

void unique_contribution_ownership_is_owned_and_unambiguous()
{
    auto project = fixture();
    project.contributions.push_back({"overlap", "module", "logical", Rva{0x201}, 1, SectionKind::Data});
    project.contributions.push_back({"highest", "module", "logical", Rva{0xffffffffu}, 1, SectionKind::Data});
    auto changed = project; changed.contributions[0].alignment = 2;
    Listing listing(project);
    for (const auto address : {0u, 0x200u, 0x201u, 0x202u, 0x300u, 0x1040u, 0xffffffffu}) {
        const Contribution* expected = nullptr; std::size_t count = 0;
        for (const auto& owner : project.contributions)
            if (address >= owner.rva.value && std::uint64_t{address - owner.rva.value} < owner.size) { expected = &owner; ++count; }
        const auto actual = listing.unique_contribution_at(Rva{address});
        require(actual.has_value() == (count == 1), "unique-owner presence differs from independent count");
        if (actual) require(actual->id == expected->id, "unique-owner identity changed");
    }
    const auto retained = listing.unique_contribution_at(Rva{0x200}); listing.reset(changed);
    require(retained && retained->id == "source" && !retained->alignment, "unique owner result borrowed mutable fields");
    require(listing.unique_contribution_at(Rva{0x200})->alignment == std::uint32_t{2}, "unique ownership retained an older revision");
    require(listing.stats().decode_calls == 0, "unique ownership caused instruction decoding");
}

void ordered_first_owner_and_bounded_symbol_prefix()
{
    auto project = fixture();
    project.contributions.push_back({"z-low", "module", "logical", Rva{100}, 300, SectionKind::Data});
    project.contributions.push_back({"a-low-expiring", "module", "logical", Rva{100}, 80, SectionKind::Data});
    project.contributions.push_back({"b-low", "module", "logical", Rva{100}, 200, SectionKind::Data});
    project.contributions.push_back({"empty-low", "module", "logical", Rva{100}, 0, SectionKind::Data});
    auto changed = project; changed.contributions.back().size = 1;
    Listing listing(project);
    for (const auto address : {0u, 100u, 179u, 180u, 200u, 299u, 300u, 399u, 400u, 0x1040u}) {
        const auto first = listing.first_contribution_at(Rva{address});
        const auto all = listing.contribution_page(listing.query_owners(Rva{address}), 0, 1);
        require(first.has_value() == !all.entries.empty(), "ordered first owner presence differs from original page");
        if (first) require(first->id == all.entries.front().id, "ordered first owner changed default creation ownership");
    }
    const auto retained = listing.first_contribution_at(Rva{100}); listing.reset(changed);
    require(retained && retained->id == "a-low-expiring", "first owner result did not own its fields");
    require(listing.first_contribution_at(Rva{100})->id == "a-low-expiring", "empty-marker update changed lexicographic precedence");
    auto dense = fixture();
    for (unsigned i = 0; i < 65536; ++i)
        dense.symbols.push_back({"cap-" + std::to_string(i), "Alias", {}, "next", Rva{0x1040}});
    Listing aliases(dense);
    const auto before = aliases.stats().symbol_address_records_examined;
    const auto two = aliases.symbol_ids_at(Rva{0x1040}, 2);
    require(aliases.stats().symbol_address_records_examined - before <= 32, "bounded address query enumerates all aliases");
    const auto complete = aliases.symbol_ids_at(Rva{0x1040});
    require(two.size() == 2 && std::equal(two.begin(), two.end(), complete.begin()), "bounded address prefix changed ordering");
    const auto scanned = aliases.stats().symbol_address_records_examined;
    require(aliases.symbol_ids_at(Rva{0x1040}, 0).empty() && aliases.stats().symbol_address_records_examined == scanned,
            "zero limit examined address records");
    require(aliases.symbol_ids_at(Rva{0x1040}, complete.size() + 1) == complete, "full address prefix changed the default contract");
}

void scale_and_exact_paging()
{
    auto project = fixture();
    project.references.clear();
    constexpr unsigned count = 130000;
    project.image.image_size = 0x200000;
    project.contributions[0].size = count * 4;
    for (unsigned i = 0; i < count; ++i)
        project.references.push_back({"r-" + std::to_string(i), "source", Rva{0x200 + i * 4},
            i % 2 ? RelocationKind::Rel32 : RelocationKind::Dir32, "s-array", i % 2 ? 0x40 : 0,
            Rva{0x1040}, i % 3 == 0 ? ReferenceState::Accepted : i % 3 == 1 ? ReferenceState::Unresolved : ReferenceState::Rejected});
    const auto original = project.references.back();
    Listing listing(project);
    const auto all = listing.query_references(identity("s-array"));
    require(all.total() == count && listing.references_to("s-array", count).size() == 256, "Full query count inherited legacy cap");
    std::size_t received = 0;
    while (received < all.total()) {
        const auto page = listing.reference_page(all, received, 10000);
        require(page.offset == received && page.total == count && page.entries.size() <= 256, "Page metadata or cap is incorrect");
        for (const auto& row : page.entries) {
            require(row.reference.id == "r-" + std::to_string(received)
                && listing.reference_position(all, row.reference.id) == received, "Paged order omitted or duplicated a reference");
            ++received;
        }
        require(page.next_offset == (received < count ? std::optional{received} : std::nullopt), "Continuation offset is incorrect");
    }
    auto query = range(ReferenceQueryMode::TargetAddress, 0x1040, 0);
    query.state = ReferenceState::Unresolved;
    std::size_t evaluated = 0;
    const auto filtered = listing.query_references(query, [&](const auto& ref) {
        ++evaluated;
        return ref.source.value >= 0x200 + (count - 100) * 4;
    });
    require(evaluated == 21667 && filtered.total() == 17, "Scale filters did not precede exact totals");
    require(listing.reference_page(filtered).entries.front().reference.id == "r-129901", "Filtered page began at an unfiltered offset");
    require(project.references.back().id == original.id && project.references.back().target_id == original.target_id
        && project.references.back().addend == original.addend && project.references.back().observed_target == original.observed_target
        && listing.stats().decode_calls == 0 && listing.stats().decoded_bytes == 0, "Queries mutated metadata or performed decoding");
}
void relocation_counts_include_no_target()
{
    auto p = fixture();
    p.references = {
        {"unnamed", "source", Rva{0x200}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Accepted},
        {"dangling", "source", Rva{0x204}, RelocationKind::Dir32, "gone", 0, {}, ReferenceState::Accepted},
        {"struck", "source", Rva{0x208}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Rejected},
        {"legacy", "source", Rva{0x20c}, RelocationKind::Dir32, {}, 0, {}, ReferenceState::Unresolved},
    };
    Listing listing(p);
    const auto summary = listing.contribution("source");
    require(summary && summary->outgoing.relocations == 2 && summary->outgoing.no_target == 2
        && summary->outgoing.struck_out == 1 && summary->outgoing.undecided == 1
        && summary->outgoing.total() == 4, "Relocation counts mix a missing target with its state");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"relocation_counts_include_no_target", relocation_counts_include_no_target},
        {"identity_and_effective_addresses", identity_and_effective_addresses},
        {"unknown_overflow_and_outside", unknown_overflow_and_outside},
        {"source_owner_fields_and_filters", source_owner_fields_and_filters},
        {"overlap_diagnostics", overlap_diagnostics},
        {"owned_symbols_and_complete_owner_candidates", owned_symbols_and_complete_owner_candidates},
        {"paging_fences_and_predicate_lifetime", paging_fences_and_predicate_lifetime},
        {"invalid_queries", invalid_queries},
        {"contribution_summary_and_backing", contribution_summary_and_backing},
        {"exact_contribution_starts_are_owned_and_reset", exact_contribution_starts_are_owned_and_reset},
        {"unique_contribution_ownership_is_owned_and_unambiguous", unique_contribution_ownership_is_owned_and_unambiguous},
        {"ordered_first_owner_and_bounded_symbol_prefix", ordered_first_owner_and_bounded_symbol_prefix},
        {"scale_and_exact_paging", scale_and_exact_paging},
    });
}
