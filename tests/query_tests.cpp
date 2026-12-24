#include "diffzilla/query.hpp"
#include "synthetic_pe.hpp"
#include "claim_fixture.hpp"
#include "discovery_fixture.hpp"
#include "diffzilla/reference.hpp"
#include "allocation_counter.hpp"
#include "reference_selection.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <limits>
#include <new>
#include <set>
#include <tuple>
#include "test_case.hpp"

namespace {
using namespace diffzilla;

using ::diffzilla::test::require;

template<class Function> void rejects(QueryErrorCode code, Function function)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { function(); }
    catch (const QueryError& error) {
        require(error.code() == code, "Incorrect query error code");
        return;
    }
    throw std::runtime_error("Expected query failure");
}

Project fixture()
{
    Project p;
    p.id = "project"; p.name = "Native query fixture";
    p.image = {"image", "synthetic.exe", std::string(64, 'a'), 0x400000, 0x4000};
    p.modules = {{"module-b", "Same", "b.obj", "modules/b.toml"},
                 {"module-a", "Same", "a.obj", "modules/a.toml"},
                 {"module-empty", "Unused", "empty.obj", "modules/empty.toml"}};
    p.sections = {{"section-b", ".data", Rva{0x2000}, 0x4000},
                  {"section-a", ".text", Rva{0x1000}, 0x2000}};
    p.contributions = {
        {"source", "module-a", "section-b", Rva{0x2100}, 0x20, SectionKind::Data},
        {"array", "module-a", "section-b", Rva{0x2000}, 0x40, SectionKind::Data},
        {"next", "module-a", "section-b", Rva{0x2040}, 0x20, SectionKind::Data},
        {"other", "module-b", "section-a", Rva{0x1000}, 0x20, SectionKind::Code},
    };
    p.symbols = {
        {"s-next", "Same", {}, "next", Rva{0x2040}},
        {"s-array", "Same", "Readable array", "array", Rva{0x2000}, SymbolBinding::External,
            SymbolKind::Data, 0x40, "type-a"},
        {"s-other", "Other", {}, "other", Rva{0x1000}, SymbolBinding::Local, SymbolKind::Function},
        {"s-end", "ArrayEnd", {}, "array", Rva{0x2040}},
        {"s-unknown", "External", {}, {}, {}},
    };
    p.references = {
        {"r-next", "source", Rva{0x2104}, RelocationKind::Rel32, "s-next", 0, Rva{0x2030}},
        {"r-array", "source", Rva{0x2100}, RelocationKind::Dir32, "s-array", 0x40, Rva{0x2030},
            ReferenceState::Accepted, "source-record:7", "relocs/a.csv", 2},
        {"r-negative", "source", Rva{0x2108}, RelocationKind::Dir32, "anchor:next", -4},
        {"r-rejected", "source", Rva{0x210c}, RelocationKind::Dir32, "s-array", 0x40,
            Rva{0x2040}, ReferenceState::Rejected},
        {"r-unresolved", "source", Rva{0x2110}, RelocationKind::Dir32, "s-unknown", 0,
            Rva{0x2040}, ReferenceState::Unresolved},
        {"r-foreign", "other", Rva{0x1000}, RelocationKind::Dir32, "s-array", 0x40},
    };
    p.types = {{"type-b", "Same", {}, {}, "types/b.toml"},
               {"type-a", "Same", 0x40, 4, "types/a.toml"}};
    p.diagnostics = {{Severity::Warning, "test-warning", "s-array", "module-a", "A saved warning"},
                     {Severity::Error, "test-error", "s-other", "module-b", "A saved error"},
                     {Severity::Error, "test-error", "s-array", "module-a", "Another saved error"}};
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"},
            {{"source-record", "Generated source", std::string(64, 'b'), "10"},
             {"source-other", "Other source", std::string(64, 'c'), "3"}}},
        {"aliases/a.csv", {"id", "symbol", "name", "source", "record"},
            {{"alias-b", "s-array", "ArrayAliasB", "source-record", "2"},
             {"alias-a", "s-array", "ArrayAliasA", "source-record", "1"}}},
        {"evidence/a.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"evidence-b", "name", "s-array", "source-record", "2", "second"},
             {"evidence-a", "name", "s-array", "source-record", "1", "first"}}},
        {"ranges/a.csv", {"id", "module", "section", "start", "end", "locked", "source", "record"},
            {{"range-b", "module-a", "section-b", "0x2000", "0x2040", "false", "source-record", "2"},
             {"range-a", "module-b", "section-a", "0x1000", "0x1020", "true", "source-record", "1"}}},
    };
    return p;
}

template<class Query, class Key> std::vector<std::string> collect(Query query, Key key)
{
    std::vector<std::string> result;
    const auto first = query(PageRequest{0, 2});
    auto page = first;
    for (;;) {
        require(page.total == first.total && page.entries.size() <= 2, "Catalog total or bound changed");
        for (const auto& value : page.entries) result.push_back(key(value));
        if (!page.next_offset) break;
        require(*page.next_offset == page.offset + page.entries.size(), "Incorrect next offset");
        page = query(PageRequest{*page.next_offset, 2});
    }
    require(result.size() == first.total, "Pagination omitted records");
    const auto terminal = query(PageRequest{first.total, 2});
    require(terminal.entries.empty() && !terminal.next_offset && terminal.offset == first.total,
            "Terminal page was not empty");
    rejects(QueryErrorCode::InvalidQuery, [&] { query(PageRequest{first.total + 1, 2}); });
    return result;
}

void catalogs_and_scopes()
{
    const auto p = fixture();
    ProjectQueries queries(p);
    const auto id = [](const auto& value) { return value.id; };
    require(collect([&](PageRequest page) { return queries.modules({}, page); }, id)
        == std::vector<std::string>{"module-a", "module-b", "module-empty"}, "Module name/ID ordering changed");
    require(collect([&](PageRequest page) { return queries.sections({}, page); }, id)
        == std::vector<std::string>{"section-a", "section-b"}, "Section RVA ordering changed");
    require(collect([&](PageRequest page) { return queries.contributions({}, page); }, id)
        == std::vector<std::string>{"other", "array", "next", "source"}, "Contribution RVA ordering changed");
    require(collect([&](PageRequest page) { return queries.symbols({}, page); }, id)
        == std::vector<std::string>{"s-other", "s-array", "s-end", "s-next", "s-unknown"},
        "Symbol address/ID ordering or unknown-address placement changed");
    require(collect([&](PageRequest page) { return queries.types({}, page); }, id)
        == std::vector<std::string>{"type-a", "type-b"}, "Type name/ID ordering changed");
    require(collect([&](PageRequest page) { return queries.references({}, page); },
        [](const auto& value) { return value.reference.id; })
        == std::vector<std::string>{"r-foreign", "r-array", "r-next", "r-negative", "r-rejected", "r-unresolved"},
        "Reference source/ID ordering changed");
    require(collect([&](PageRequest page) { return queries.diagnostics({}, page); },
        [](const auto& value) { return value.entity_id + ":" + value.code; })
        == std::vector<std::string>{"s-array:test-error", "s-array:test-warning", "s-other:test-error"},
        "Diagnostic ordering changed");
    for (const auto kind : {MetadataKind::Source, MetadataKind::Alias, MetadataKind::Evidence, MetadataKind::Range}) {
        MetadataQuery query; query.kind = kind;
        const auto values = collect([&](PageRequest page) { return queries.metadata(query, page); }, id);
        require(values.size() == 2 && values[0] < values[1], "Metadata ID ordering changed");
    }
    SymbolQuery symbols; symbols.name = "sAmE"; symbols.module_id = "module-a";
    require(queries.symbols(symbols).total == 2, "Symbol name/scope filter changed");
    symbols.contribution_id = "array"; symbols.section_id = "section-b"; symbols.type_id = "type-a";
    const auto scoped = queries.symbols(symbols);
    require(scoped.total == 1 && scoped.entries.at(0).id == "s-array", "Combined symbol scopes changed");
    symbols.name = "readable";
    require(queries.symbols(symbols).total == 1, "Saved display name is not searchable");
    symbols = {}; symbols.address.known = false;
    require(queries.symbols(symbols).entries.at(0).id == "s-unknown", "Unknown-address filter changed");
    symbols = {}; symbols.address.begin = Rva{0x2040}; symbols.address.end = 0x2100;
    require(queries.symbols(symbols).total == 2, "Half-open address filter changed");
    TypeQuery type; type.id = "type-a";
    const auto opaque = queries.types(type).entries.at(0);
    require(opaque.size == 0x40u && opaque.alignment == 4u && opaque.bundle == "types/a.toml",
            "Native opaque type fields changed");
    ReferenceCatalogQuery references; references.state = ReferenceState::Rejected;
    references.contribution_id = "source"; references.module_id = "module-a"; references.name = "same";
    require(queries.references(references).total == 1, "Reference state/name/scope filtering changed");
    ReferenceQuery relation; relation.mode = ReferenceQueryMode::TargetAddress; relation.begin = Rva{0x2040};
    references = {}; references.relation = relation;
    require(queries.references(references).total == 4, "Resolved-address reference selection differs from Listing");
    relation.mode = ReferenceQueryMode::TargetIdentity; relation.id = "s-array"; references.relation = relation;
    require(queries.references(references).total == 3, "Bound identity selection changed");
    ContributionQuery contributions; contributions.module_id = "module-b"; contributions.kind = SectionKind::Code;
    require(queries.contributions(contributions).entries.at(0).id == "other", "Contribution scope/storage filter changed");
    DiagnosticQuery diagnostic; diagnostic.module_id = "module-a"; diagnostic.severity = Severity::Warning;
    require(queries.diagnostics(diagnostic).total == 1, "Diagnostic filter changed");
    MetadataQuery metadata; metadata.kind = MetadataKind::Alias; metadata.entity_id = "s-array";
    metadata.source_id = "source-record"; metadata.name = "aliasa";
    auto row = queries.metadata(metadata).entries.at(0);
    require(row.id == "alias-a" && row.fields.at("record") == "1" && row.path == "aliases/a.csv" && row.row == 1,
            "Metadata fields or original placement changed");
    row.fields["name"] = "Changed returned record";
    require(queries.metadata(metadata).entries.at(0).fields.at("name") == "ArrayAliasA", "Catalog leaked mutable borrowed records");
    metadata = {}; metadata.kind = MetadataKind::Range; metadata.module_id = "module-a";
    metadata.section_id = "section-b";
    require(queries.metadata(metadata).entries.at(0).fields.at("start") == "0x2000", "Range cells lost native encoding");
    metadata.module_id.clear(); metadata.section_id.clear(); metadata.address.begin = Rva{0x2000};
    metadata.address.end = 0x2040;
    require(queries.metadata(metadata).total == 1, "Range start-address filtering changed");
    metadata.kind = MetadataKind::Evidence;
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.metadata(metadata); });
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols({}, {0, 0}); });
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols({}, {0, 257}); });
    symbols = {}; symbols.module_id = "missing";
    rejects(QueryErrorCode::NotFound, [&] { queries.symbols(symbols); });
    symbols = {}; symbols.address.known = false; symbols.address.begin = Rva{0};
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols(symbols); });
    symbols = {}; symbols.address.end = (std::uint64_t{1} << 32) + 1;
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols(symbols); });
    type = {}; type.order = CatalogOrder::Address;
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.types(type); });
    contributions = {}; contributions.order = CatalogOrder::Name;
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.contributions(contributions); });
    metadata = {}; metadata.source_id = "source-record";
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.metadata(metadata); });
}

void module_summary_edges()
{
    auto p = fixture();
    p.contributions.push_back({"zero", "module-a", "section-a", Rva{0}, 0});
    const auto modules = summarize_modules(p);
    require(modules[0].id == "module-a" && modules[0].allocation_count == 4
        && modules[0].allocated_bytes == 0x80 && modules[0].first_address == Rva{0},
        "Module totals or zero-size first address changed");
    require(!modules[2].first_address && modules[2].allocation_count == 0, "Empty module summary changed");
    p.contributions.push_back({"huge", "module-a", "section-a", Rva{0}, std::numeric_limits<std::uint64_t>::max()});
    const auto overflow = summarize_modules(p)[0];
    require(overflow.allocated_bytes_overflow && overflow.allocated_bytes == std::numeric_limits<std::uint64_t>::max(),
            "Inherited overflowing total lacks explicit status");
}

void reference_binding_is_retained_and_bounded()
{
    const auto base = fixture();
    Listing original(base);
    for (const auto& reference : base.references) {
        const auto full = inspect_project_reference(base, original, reference.id);
        const auto binding = inspect_reference_binding(original, reference.id);
        require(binding.facts.reference.id == reference.id && binding.facts.anchor == full.facts.anchor
            && binding.facts.intended_target == full.facts.intended_target && binding.rebind_problem == full.rebind_problem,
            "binding facts or refusal policy differ from full inspection");
    }
    rejects(QueryErrorCode::NotFound, [&] { inspect_reference_binding(original, "missing"); });
    std::vector<benchmark::AllocationCounts> allocations;
    for (unsigned population : {64u, 4096u, 100000u}) {
        auto project = base;
        std::vector<Contribution> noise;
        for (unsigned i = 0; i < population; ++i) {
            noise.push_back({"noise-" + std::to_string(i), "module-a", "section-a", Rva{0x3000}, 0, SectionKind::Data});
            project.extra_tables.front().rows.push_back({"noise-source-" + std::to_string(i), "Noise", std::string(64, 'b'), "0"});
        }
        project.contributions.insert(project.contributions.begin(), noise.begin(), noise.end());
        Listing listing(project);
        benchmark::begin_allocations(); const auto binding = inspect_reference_binding(listing, "r-array");
        allocations.push_back(benchmark::end_allocations());
        require(binding.facts.reference.id == "r-array" && binding.facts.anchor == Rva{0x2000}
            && binding.facts.intended_target == Rva{0x2040} && binding.rebind_problem.empty(), "dense binding facts changed");
        require(allocations.back().requested_bytes <= 4096, "binding inspection allocates project-sized presentation");
        std::cout << "{\"binding_population\":" << population << ",\"allocation_calls\":" << allocations.back().calls
            << ",\"requested_bytes\":" << allocations.back().requested_bytes << "}\n";
    }
    for (const auto& value : allocations)
        require(value.calls == allocations.front().calls && value.requested_bytes == allocations.front().requested_bytes,
            "binding inspection allocation grows with unrelated owners or provenance");
}

void inspections_and_image_identity()
{
    auto bytes = testing::SyntheticPe{}.build();
    testing::put32(bytes, testing::SyntheticPe::at(0x2100), 0x402040);
    testing::put32(bytes, testing::SyntheticPe::at(0x2104), static_cast<std::uint32_t>(0x2040 - 0x2108));
    testing::put32(bytes, testing::SyntheticPe::at(0x2108), 0x40203c);
    testing::put32(bytes, testing::SyntheticPe::at(0x210c), 0x402040);
    testing::put32(bytes, testing::SyntheticPe::at(0x2110), 0x402040);
    const auto image = parse_pe(std::move(bytes));
    auto p = fixture();
    p.image.sha256 = image.sha256();
    verify_project_image(p.image, image);
    Listing listing(p, &image);
    const auto array = inspect_project_reference(p, listing, "r-array", &image);
    require(array.facts.anchor == Rva{0x2000} && array.facts.intended_target == Rva{0x2040}
        && array.image_target == Rva{0x2040} && array.original_field == 0x402040u
        && array.facts.reference.observed_target == Rva{0x2030}, "Original, observed and intended targets were conflated");
    require(array.facts.reference.id == "r-array" && array.facts.reference.addend == 0x40
        && array.facts.reference.file == "relocs/a.csv" && array.facts.reference.line == 2
        && array.source_offset == 0 && array.provenance_label == "Generated source record 7",
        "Reference identity or source/provenance facts changed");
    const auto relative = inspect_project_reference(p, listing, "r-next", &image);
    require(relative.image_target == Rva{0x2040}, "Original REL32 target changed");
    const auto negative = inspect_project_reference(p, listing, "r-negative", &image);
    require(negative.facts.anchor == Rva{0x2040} && negative.facts.intended_target == Rva{0x203c}
        && negative.image_target == Rva{0x203c}, "Negative anchor addend changed");
    const auto unresolved = inspect_project_reference(p, listing, "r-unresolved", &image);
    require(unresolved.image_target == Rva{0x2040} && !unresolved.facts.anchor
        && !unresolved.rebind_problem.empty(), "Unresolved reference lost original image observation");
    const auto rejected = inspect_project_reference(p, listing, "r-rejected", &image);
    require(rejected.image_target == Rva{0x2040} && !rejected.rebind_problem.empty(),
            "Rejected reference lost original image observation");
    const auto no_image = inspect_project_reference(p, listing, "r-array");
    require(!no_image.image_target && !no_image.original_field, "Image bytes inferred without an attached image");
    const auto preview = preview_reference_rebind(p, "r-array", "s-next");
    require(preview.id == "r-array" && preview.target_id == "s-next" && preview.addend == 0
        && preview.observed_target == Rva{0x2030}, "One-past preview changed intent or saved observation");
    const auto negative_preview = preview_reference_rebind(p, "r-negative", "array");
    require(negative_preview.target_id == "anchor:array" && negative_preview.addend == 0x3c,
            "Contribution-anchor preview changed negative binding intent");
    rejects(QueryErrorCode::ValidationFailed, [&] { preview_reference_rebind(p, "r-rejected", "s-next"); });
    rejects(QueryErrorCode::NotFound, [&] { inspect_project_reference(p, listing, "missing"); });
    const auto symbol = inspect_project_symbol(p, listing, "s-array");
    require(symbol.bound_references == 3 && symbol.foreign_accepted_references == 1
        && symbol.owner && symbol.owner->contribution.id == "array" && symbol.type && symbol.type->id == "type-a",
        "Symbol facts differ from native bound identities");
    const auto contribution = inspect_project_contribution(p, listing, "array");
    require(contribution.facts.symbol_count == 2 && contribution.next && contribution.next->id == "next"
        && contribution.mergeable && contribution.facts.file_backed_bytes == 0x40,
        "Contribution facts differ from Listing summaries");
    for (unsigned mismatch = 0; mismatch < 3; ++mismatch) {
        auto wrong = p;
        if (mismatch == 0) wrong.image.sha256 = std::string(64, '0');
        if (mismatch == 1) ++wrong.image.image_base;
        if (mismatch == 2) ++wrong.image.image_size;
        rejects(QueryErrorCode::ImageMismatch, [&] { verify_project_image(wrong.image, image); });
        rejects(QueryErrorCode::ImageMismatch, [&] { ProjectQueries queries(wrong, &image); });
        rejects(QueryErrorCode::ImageMismatch, [&] { inspect_project_reference(wrong, listing, "r-array", &image); });
    }
}

void verify_allocation_counter()
{
    benchmark::begin_allocations();
    void* volatile probe = ::operator new(64);
    ::operator delete(probe);
    const auto sanity = benchmark::end_allocations();
    require(sanity.calls >= 1 && sanity.requested_bytes >= 64, "Allocation counter is inactive");
}

void inspection_reference_summaries_and_allocation_bound()
{
    verify_allocation_counter();
    const auto verify = [](const Project& project, const Listing& listing) {
        for (const auto& symbol : project.symbols) {
            const auto actual = inspect_project_symbol(project, listing, symbol.id);
            const auto owner = std::ranges::find(project.contributions, symbol.contribution_id, &Contribution::id);
            const auto module = owner == project.contributions.end() ? StableId{} : owner->module_id;
            ReferenceQuery query; query.id = symbol.id;
            const auto handle = listing.query_references(query);
            std::size_t foreign = 0;
            for (std::size_t offset = 0; offset < handle.total();) {
                const auto page = listing.reference_page(handle, offset, 256);
                for (const auto& row : page.entries)
                    if (row.reference.state == ReferenceState::Accepted
                        && (module.empty() || row.source_module_id != module)) ++foreign;
                if (!page.next_offset) break;
                offset = *page.next_offset;
            }
            require(actual.bound_references == handle.total() && actual.foreign_accepted_references == foreign,
                "Symbol reference summary differs from the paged identity oracle");
        }
        for (const auto& owner : project.contributions) {
            const auto actual = listing.contribution(owner.id);
            for (const bool incoming : {false, true}) {
                ReferenceQuery query; query.id = owner.id;
                query.mode = incoming ? ReferenceQueryMode::TargetContribution : ReferenceQueryMode::SourceOwner;
                const auto handle = listing.query_references(query);
                ListingReferenceCounts expected;
                for (std::size_t offset = 0; offset < handle.total();) {
                    const auto page = listing.reference_page(handle, offset, 256);
                    for (const auto& row : page.entries) {
                        if (row.reference.state == ReferenceState::Accepted) { ++expected.relocations; if (row.target_name.empty() && row.target_contribution_id.empty()) ++expected.no_target; }
                        else if (row.reference.state == ReferenceState::Unresolved) ++expected.undecided;
                        else ++expected.struck_out;
                    }
                    if (!page.next_offset) break;
                    offset = *page.next_offset;
                }
                const auto& observed = incoming ? actual->incoming : actual->outgoing;
                require(observed.no_target == expected.no_target && observed.relocations == expected.relocations && observed.undecided == expected.undecided
                    && observed.struck_out == expected.struck_out, "Owner reference counts differ from paged native queries");
            }
        }
    };
    std::vector<benchmark::AllocationCounts> allocations;
    for (const auto population : {2400u, 24000u}) {
        auto project = fixture(); project.references.clear();
        const StableId targets[]{"s-array", "s-next", "s-unknown", "anchor:array"};
        const StableId sources[]{"source", "other", "array", "next", {}};
        const ReferenceState states[]{ReferenceState::Accepted, ReferenceState::Unresolved, ReferenceState::Rejected};
        for (unsigned i = 0; i < population; ++i) {
            ProjectReference ref; ref.id = "inspection-reference-record-" + std::to_string(i);
            ref.state = states[i % 3]; ref.target_id = targets[i % 4]; ref.contribution_id = sources[(i / 12) % 5];
            if (ref.contribution_id.empty() && ref.state == ReferenceState::Accepted) ref.contribution_id = "other";
            if (i % 23 == 0 && ref.state != ReferenceState::Accepted) ref.target_id.clear();
            ref.source = Rva{i % 19 == 0 ? 0x5000u : 0x2100u + 4 * (i % 4)};
            ref.kind = RelocationKind::Dir32;
            project.references.push_back(std::move(ref));
        }
        Listing listing(project);
        benchmark::begin_allocations();
        const auto inspected = inspect_project_symbol(project, listing, "s-array");
        allocations.push_back(benchmark::end_allocations());
        require(inspected.bound_references > 256, "Dense inspection fixture no longer crosses reference pages");
        verify(project, listing);
        auto revised = project;
        revised.contributions[1].module_id = "module-b";
        listing.reset(revised); verify(revised, listing);
        revised.references.erase(revised.references.begin(), revised.references.begin() + 17);
        for (auto& ref : revised.references) if (ref.state == ReferenceState::Accepted) ref.state = ReferenceState::Rejected;
        listing.reset(revised); verify(revised, listing);
    }
    std::cout << "Inspection allocation proof: " << allocations[0].calls << '/' << allocations[0].requested_bytes
        << " at 2.4k references; " << allocations[1].calls << '/' << allocations[1].requested_bytes << " at 24k references\n";
    require(allocations[1].calls <= allocations[0].calls + 4
        && allocations[1].requested_bytes <= allocations[0].requested_bytes + 256,
        "Symbol inspection allocation traffic grows with incoming references");
    require(allocations[1].calls <= 128 && allocations[1].requested_bytes <= 8192,
        "Symbol inspection materializes dense reference records");
}

void indexed_rebind_preview_oracle_and_allocation_bound()
{
    verify_allocation_counter();
    const auto same = [](const ProjectReference& a, const ProjectReference& b) {
        return std::tie(a.id, a.contribution_id, a.source.value, a.kind, a.target_id, a.addend,
            a.observed_target, a.state, a.provenance, a.file, a.line)
            == std::tie(b.id, b.contribution_id, b.source.value, b.kind, b.target_id, b.addend,
                b.observed_target, b.state, b.provenance, b.file, b.line);
    };
    auto project = fixture();
    project.symbols.push_back({"s-high", "High", {}, {}, Rva{0xfffffff0u}});
    project.symbols.push_back({"s-low", "Low", {}, {}, Rva{0}});
    project.contributions.push_back({"zero", "module-a", "section-b", Rva{0x2040}, 0, SectionKind::Data});
    project.references.push_back({"overflow", "source", Rva{0x2100}, RelocationKind::Dir32, "s-high", 32});
    project.references.push_back({"underflow", "source", Rva{0x2104}, RelocationKind::Dir32, "s-low", -1});
    project.references.push_back({"unknown-anchor", "source", Rva{0x2108}, RelocationKind::Dir32, "s-unknown"});
    project.references.push_back({"top-field", "source", Rva{0xffffffffu}, RelocationKind::Dir32, "s-array"});
    project.references.push_back({"last-valid-field", "source", Rva{0xfffffffcu}, RelocationKind::Dir32, "s-array"});
    const auto verify = [&](const Project& input, const Listing& listing) {
        const auto before = input.references;
        std::vector<StableId> references{"missing-reference"};
        for (const auto& ref : input.references) references.push_back(ref.id);
        const StableId targets[]{"s-array", "s-next", "array", "anchor:next", "zero", "s-unknown",
            "s-high", "s-low", "missing-target", "anchor:missing"};
        for (const auto& id : references) for (const auto& target : targets) {
            std::optional<ProjectReference> expected;
            std::optional<QueryErrorCode> error;
            std::string message;
            try { expected = preview_reference_rebind(input, id, target); }
            catch (const QueryError& e) { error = e.code(); message = e.what(); }
            try {
                const auto actual = preview_reference_rebind(listing, id, target);
                require(expected && !error && same(actual.reference, *expected), "Indexed preview changed a native reference field");
                const auto anchor = project_symbol_rva(input, expected->target_id);
                const auto previous = project_symbol_rva(input,
                    std::ranges::find(input.references, id, &ProjectReference::id)->target_id);
                const auto original = std::ranges::find(input.references, id, &ProjectReference::id);
                require(actual.anchor == anchor && previous
                    && std::int64_t{actual.intended.value} == std::int64_t{previous->value} + original->addend,
                    "Indexed preview changed the selected anchor or current intent");
            } catch (const QueryError& e) {
                require(error && e.code() == *error && e.what() == message, "Indexed preview changed native refusal semantics");
            }
        }
        for (std::size_t i = 0; i < before.size(); ++i)
            require(same(input.references[i], before[i]), "Preview mutated its indexed project revision");
    };
    Listing listing(project); verify(project, listing);
    auto revised = project; revised.symbols[0].rva = Rva{0x2050}; revised.references[1].addend = -4;
    listing.reset(revised); verify(revised, listing);
    auto malformed = project; malformed.references.push_back(malformed.references.front());
    rejects(QueryErrorCode::ValidationFailed, [&] { preview_reference_rebind(malformed, "r-array", "s-next"); });
    try { listing.reset(malformed); throw std::runtime_error("Malformed revision entered a preview index"); }
    catch (const ValidationError&) {}
    rejects(QueryErrorCode::ValidationFailed, [&] { preview_reference_rebind(listing, "r-array", "s-next"); });
    listing.reset(project); verify(project, listing);
    std::vector<benchmark::AllocationCounts> allocations;
    for (const auto population : {2400u, 24000u}) {
        auto dense = fixture();
        for (unsigned i = 0; i < population; ++i) {
            auto ref = dense.references[3]; ref.id = "preview-unrelated-reference-" + std::to_string(i);
            dense.references.push_back(std::move(ref));
        }
        Listing view(dense);
        benchmark::begin_allocations();
        const auto result = preview_reference_rebind(view, "r-array", "s-next");
        allocations.push_back(benchmark::end_allocations());
        require(result.reference.addend == 0 && result.intended == Rva{0x2040}, "Dense preview changed binding intent");
    }
    std::cout << "Preview allocation proof: " << allocations[0].calls << '/' << allocations[0].requested_bytes
        << " at 2.4k unrelated references; " << allocations[1].calls << '/' << allocations[1].requested_bytes << " at 24k\n";
    require(allocations[1].calls <= allocations[0].calls + 4
        && allocations[1].requested_bytes <= allocations[0].requested_bytes + 256,
        "Rebind preview allocation traffic grows with unrelated references");
    require(allocations[1].calls <= 512 && allocations[1].requested_bytes <= 65536,
        "Rebind preview allocates project-sized validation state");
}

void exact_symbol_addresses_are_indexed_and_reset()
{
    verify_allocation_counter();
    auto project = fixture();
    project.symbols.push_back({"s-zero", "Zero", {}, {}, Rva{0}});
    project.symbols.push_back({"s-max", "Max", {}, {}, Rva{0xffffffffu}});
    const auto verify = [&](const Listing& listing, const Project& input) {
        for (const auto address : {0u, 0x1000u, 0x2000u, 0x2040u, 0x2041u, 0xffffffffu}) {
            std::vector<StableId> expected;
            for (const auto& symbol : input.symbols) if (symbol.rva == Rva{address}) expected.push_back(symbol.id);
            std::ranges::sort(expected);
            require(listing.symbol_ids_at(Rva{address}) == expected, "Exact-address symbols differ from the project oracle");
        }
    };
    Listing listing(project); verify(listing, project);
    auto revised = project; revised.symbols[0].rva = Rva{0x2041}; revised.symbols[1].rva.reset();
    revised.symbols.push_back({"s-new", "New", {}, {}, Rva{0x2040}});
    listing.reset(revised); verify(listing, revised);
    auto malformed = revised; malformed.symbols.push_back(malformed.symbols.front());
    try { listing.reset(malformed); throw std::runtime_error("Malformed symbols entered an address index"); }
    catch (const ValidationError&) {}
    try { (void)listing.symbol_ids_at(Rva{0}); throw std::runtime_error("Failed-reset address lookup was accepted"); }
    catch (const ValidationError&) {}
    listing.reset(project); verify(listing, project);
    std::vector<benchmark::AllocationCounts> allocations;
    for (const auto population : {2400u, 24000u}) {
        auto dense = fixture();
        for (unsigned i = 0; i < population; ++i)
            dense.symbols.push_back({"unrelated-address-" + std::to_string(i), "Unrelated", {}, {}, Rva{0x10000u + i}});
        Listing view(dense);
        const auto before = view.stats().symbol_address_records_examined;
        benchmark::begin_allocations();
        const auto result = view.symbol_ids_at(Rva{0x2000});
        allocations.push_back(benchmark::end_allocations());
        const auto examined = view.stats().symbol_address_records_examined - before;
        require(result == std::vector<StableId>{"s-array"}, "Unrelated symbols changed exact address matches");
        std::cout << "Exact address work: " << examined << " at " << population << " unrelated symbols\n";
        require(examined <= 64, "Exact symbol address lookup scans unrelated symbols");
    }
    require(allocations[1].calls <= allocations[0].calls + 4
        && allocations[1].requested_bytes <= allocations[0].requested_bytes + 256
        && allocations[1].calls <= 128 && allocations[1].requested_bytes <= 8192,
        "Exact address lookup allocates project-sized symbol state");
    std::cout << "Exact address allocations: " << allocations[0].calls << "/" << allocations[0].requested_bytes
        << " versus " << allocations[1].calls << "/" << allocations[1].requested_bytes << "\n";
}

void explicit_reference_decisions_are_atomic_and_bounded()
{
    verify_allocation_counter();
    auto project = fixture();
    project.references = {
        {"first", "source", Rva{0x2100}, RelocationKind::Dir32, "s-array", -4,
            Rva{0x2000}, ReferenceState::Unresolved, "provenance", "a.csv", 17},
        {"second", "source", Rva{0x2104}, RelocationKind::Rel32, "s-next", 8,
            Rva{0x2048}, ReferenceState::Rejected},
        {"unbound", "source", Rva{0x2108}, RelocationKind::Dir32, {}, 0},
        {"ownerless", {}, Rva{0x210c}, RelocationKind::Dir32, "s-next", 0},
    };
    const auto unchanged_fields = [](const ProjectReference& a, const ProjectReference& b) {
        return std::tie(a.id, a.contribution_id, a.source.value, a.kind, a.target_id, a.addend,
            a.observed_target, a.provenance, a.file, a.line)
            == std::tie(b.id, b.contribution_id, b.source.value, b.kind, b.target_id, b.addend,
                b.observed_target, b.provenance, b.file, b.line);
    };
    const auto refusal = [&](ReferenceFilter filter, ReferenceState state, std::string_view expected) {
        const auto before = project.references;
        bool refused = false;
        try { (void)decide_references(project, filter, state); }
        catch (const ValidationError& e) { refused = true; require(e.what() == expected, "Batch decision changed refusal priority/message"); }
        require(refused, "Batch decision accepted an invalid selection");
        for (std::size_t i = 0; i < before.size(); ++i)
            require(unchanged_fields(before[i], project.references[i]) && before[i].state == project.references[i].state,
                "Failed explicit decision partially mutated records");
    };
    refusal({{"first", "missing", "unbound"}}, ReferenceState::Accepted,
        "Cannot restore a relocation: no reference has the identity missing");
    refusal({{"first", "unbound", "missing"}}, ReferenceState::Accepted,
        "Cannot restore a relocation: no reference has the identity missing");
    refusal({{"second", "ownerless"}}, ReferenceState::Accepted,
        "Cannot restore a relocation: ownerless has no owning allocation");
    refusal({{"missing"}}, static_cast<ReferenceState>(99), "Cannot decide a relocation: unknown reference state");
    ReferenceFilter invalid{{"missing"}}; invalid.module_id = "bad-module";
    refusal(invalid, ReferenceState::Rejected, "Cannot strike out a relocation: no module has the identity bad-module");
    invalid.module_id.clear(); invalid.contribution_id = "bad-owner";
    refusal(invalid, ReferenceState::Rejected, "Cannot strike out a relocation: no allocation has the identity bad-owner");
    ReferenceFilter filter{{"second", "first", "second", "first"}};
    filter.module_id = "module-b"; filter.contribution_id = "other";
    filter.target_id = "ignored-target"; filter.kind = RelocationKind::Dir32;
    filter.begin = Rva{0}; filter.end = 1;
    const auto original = project.references;
    require(decide_references(project, filter, ReferenceState::Accepted) == 2, "Explicit duplicates changed the decision count or inherited filter predicates");
    require(decide_references(project, filter, ReferenceState::Accepted) == 0, "Repeated decision did not report a no-op");
    require(decide_references(project, filter, ReferenceState::Rejected) == 2, "Explicit reopen missed decided records");
    for (std::size_t i = 0; i < original.size(); ++i) {
        require(unchanged_fields(original[i], project.references[i]), "Decision changed binding metadata");
        require(project.references[i].state == (i < 2 ? ReferenceState::Rejected : original[i].state), "Decision touched an unselected record");
    }
    require(decide_references(project, {{"ownerless", "unbound"}}, ReferenceState::Rejected) == 2,
        "Rejecting unbound/ownerless records was refused");
    // The public helper does not validate whole projects. Preserve first-match
    // behavior even for a malformed duplicate identity; callers own validation.
    project.references.push_back(project.references.front());
    require(decide_references(project, {{"first", "first"}}, ReferenceState::Accepted) == 1
        && project.references.back().state == ReferenceState::Rejected, "Duplicate project identity no longer selects the first record");
    std::vector<benchmark::AllocationCounts> allocations;
    for (const auto population : {2400u, 24000u}) {
        auto dense = fixture(); dense.references.clear();
        for (unsigned i = 0; i < population; ++i) {
            auto ref = original.front(); ref.id = "decision-record-" + std::to_string(i); dense.references.push_back(std::move(ref));
        }
        ReferenceFilter selection;
        for (unsigned i = 0; i < 256; ++i) selection.ids.push_back(dense.references[i * (population - 1) / 255].id);
        benchmark::begin_allocations();
        const auto count = decide_references(dense, selection, ReferenceState::Accepted);
        allocations.push_back(benchmark::end_allocations());
        require(count == 256, "Dense batch decision lost selected identities");
        const auto receipt = detail::select_explicit_references(dense, selection.ids);
        std::cout << "Decision selection work: " << receipt.reference_records_examined << " records / "
            << receipt.requested_ids_examined << " IDs at " << population << " references\n";
        require(receipt.reference_records_examined <= population && receipt.requested_ids_examined <= 2 * selection.ids.size(),
            "Explicit decision selection repeats project-wide reference searches");
    }
    std::cout << "Decision allocation proof: " << allocations[0].calls << '/' << allocations[0].requested_bytes
        << " at 2.4k references; " << allocations[1].calls << '/' << allocations[1].requested_bytes << " at 24k\n";
    require(allocations[1].calls <= allocations[0].calls + 4
        && allocations[1].requested_bytes <= allocations[0].requested_bytes + 256,
        "Decision selection allocates a full reference index");
    require(allocations[1].calls <= 1024 && allocations[1].requested_bytes <= 131072,
        "Decision selection exceeds its bounded batch scratch space");
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            const auto candidate = std::filesystem::temp_directory_path()
                / ("diffzilla-query-" + std::to_string(seed) + "-" + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate)) { path = candidate; return; }
        }
        throw std::runtime_error("Cannot create query test directory");
    }
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
    std::filesystem::path path;
};

void contribution_neighbors_preserve_original_order()
{
    Project project; project.id = "neighbor-project"; project.name = "Neighbor project";
    project.image = {"image", "metadata-only", std::string(64, 'a'), 0x400000, 0x4000};
    project.sections = {{"section", ".all", Rva{0}, std::uint64_t{1} << 32}};
    project.modules = {{"a", "A", "a.obj", "modules/a.toml"}, {"b", "B", "b.obj", "modules/b.toml"}};
    project.contributions = {{"owner", "a", "section", Rva{0x1000}, 1, SectionKind::Data},
        {"empty-first", "a", "section", Rva{0x1001}, 0, SectionKind::Data},
        {"incompatible-first", "b", "section", Rva{0x1001}, 1, SectionKind::Code},
        {"compatible-later", "a", "section", Rva{0x1001}, 7, SectionKind::Data},
        {"gap", "a", "section", Rva{0x2000}, 1, SectionKind::Data},
        {"empty", "a", "section", Rva{0x3000}, 0, SectionKind::Data},
        {"highest", "a", "section", Rva{0xffffffffu}, 1, SectionKind::Data},
        {"zero-address", "a", "section", Rva{0}, 1, SectionKind::Data}};
    for (unsigned order = 0; order < 2; ++order) {
        if (order) std::ranges::reverse(project.contributions);
        Listing listing(project);
        for (const auto& owner : project.contributions) {
            const auto end = std::uint64_t{owner.rva.value} + owner.size;
            const auto found = std::ranges::find_if(project.contributions, [&](const auto& value) { return value.size && value.rva.value == end; });
            const auto result = inspect_project_contribution(project, listing, owner.id);
            require(result.next.has_value() == (found != project.contributions.end()), "contribution inspection next presence changed");
            const bool mergeable = found != project.contributions.end() && found->module_id == owner.module_id
                && found->section_id == owner.section_id && found->kind == owner.kind;
            require(result.mergeable == mergeable, "inspection skipped the first incompatible neighbor");
            if (result.next) require(result.next->id == found->id && result.next->size == found->size,
                                     "inspection changed first input-order neighbor identity");
        }
        rejects(QueryErrorCode::NotFound, [&] { inspect_project_contribution(project, listing, "missing"); });
    }
}

void atomic_definitions()
{
    TemporaryDirectory directory;
    const auto root = directory.path / "project";
    save_project_new(fixture(), root);
    ProjectEditor editor(load_project_snapshot(root));
    const auto initial_contributions = editor.draft().contributions.size();
    const auto initial_symbols = editor.draft().symbols.size();
    DefineDescriptor definition;
    definition.start = Rva{0x1100}; definition.end = 0x1110;
    definition.module_id = "module-a"; definition.section_id = "section-a";
    definition.name = "  NewFunction  "; definition.kind = SymbolKind::Function;
    definition.storage = SectionKind::Code; definition.binding = SymbolBinding::Local;
    const auto created = define_project_record(editor, definition);
    require(created.changed && !created.contribution_id.empty() && !created.symbol_id.empty(), "Definition did not return actual IDs");
    const auto owner = std::ranges::find(editor.draft().contributions, created.contribution_id, &Contribution::id);
    const auto symbol = std::ranges::find(editor.draft().symbols, created.symbol_id, &ProjectSymbol::id);
    require(owner != editor.draft().contributions.end() && symbol != editor.draft().symbols.end()
        && symbol->contribution_id == owner->id && symbol->name == "NewFunction"
        && symbol->kind == SymbolKind::Function && symbol->binding == SymbolBinding::Local,
        "Atomic definition records differ from requested fields");
    require(editor.undo_labels() == std::vector<std::string>{"Define function NewFunction"}, "Definition added multiple history groups");
    require(editor.undo() && editor.draft().contributions.size() == initial_contributions
        && editor.draft().symbols.size() == initial_symbols && !editor.is_dirty(), "Definition undo left half a record");
    const auto fail_without_changes = [&](const DefineDescriptor& request, QueryErrorCode code) {
        const auto contributions = editor.draft().contributions.size(), symbols = editor.draft().symbols.size();
        const auto undo = editor.undo_labels(), redo = editor.redo_labels();
        const auto dirty = editor.is_dirty();
        rejects(code, [&] { define_project_record(editor, request); });
        require(editor.draft().contributions.size() == contributions && editor.draft().symbols.size() == symbols
            && editor.undo_labels() == undo && editor.redo_labels() == redo && editor.is_dirty() == dirty,
            "Failed definition changed draft or history");
    };
    definition.name = "Invalid\nName";
    fail_without_changes(definition, QueryErrorCode::ValidationFailed);
    definition.name = "NewFunction"; definition.module_id = "missing";
    fail_without_changes(definition, QueryErrorCode::ValidationFailed);
    definition.module_id = "module-a"; definition.start = Rva{0x1004}; definition.end = 0x1010;
    fail_without_changes(definition, QueryErrorCode::ValidationFailed);
    definition.deliberate = true;
    const auto deliberate = define_project_record(editor, definition);
    require(deliberate.changed && editor.undo_labels().size() == 1, "Deliberate overlap was refused");
    require(editor.undo(), "Cannot undo deliberate definition");
    definition.deliberate = false; definition.start = Rva{0x1100}; definition.end = 0x2001;
    fail_without_changes(definition, QueryErrorCode::ValidationFailed);
    definition.end = definition.start.value;
    fail_without_changes(definition, QueryErrorCode::InvalidDefinition);
    definition.end = (std::uint64_t{1} << 32) + 1;
    fail_without_changes(definition, QueryErrorCode::InvalidDefinition);
    definition.end = 0x1110; definition.name = " \t ";
    fail_without_changes(definition, QueryErrorCode::InvalidDefinition);
    definition.name = "NewData"; definition.start = Rva{0x2200}; definition.end = 0x2210;
    definition.section_id = "section-b"; definition.kind = SymbolKind::Data; definition.storage = SectionKind::Bss;
    definition.size = 8; definition.binding = SymbolBinding::External;
    const auto data = define_project_record(editor, definition);
    require(data.changed && editor.undo_labels().back() == "Define data NewData", "Data definition label changed");
    const auto data_symbol = std::ranges::find(editor.draft().symbols, data.symbol_id, &ProjectSymbol::id);
    require(data_symbol != editor.draft().symbols.end() && data_symbol->size == 8 && data_symbol->kind == SymbolKind::Data,
            "Data definition lost optional symbol size");
    require(editor.redo_labels().empty(), "Successful definition did not clear redo history");
}

void definitions_in_a_section_with_a_claim_use_the_original()
{
    const auto image = parse_pe(testing::switch_bytes());
    TemporaryDirectory temporary;
    const auto root = temporary.path / "project";
    save_project_new(testing::discovery_project(image), root);
    testing::save_claims(root, image, {testing::unrelated_claim(image, "text", Rva{0x1180})});
    ProjectEditor editor(load_project_snapshot(root));
    DefineDescriptor definition;
    definition.start = Rva{0x1100}; definition.end = 0x1110; definition.name = "defined";
    definition.module_id = "module"; definition.section_id = "text";
    rejects(QueryErrorCode::ValidationFailed, [&] { define_project_record(editor, definition); });
    require(define_project_record(editor, definition, &image).changed, "The definition changed nothing");
    definition.start = Rva{0x1178}; definition.end = 0x1188; definition.name = "over_the_claim"; definition.size = 0x10;
    rejects(QueryErrorCode::ValidationFailed, [&] { define_project_record(editor, definition, &image); });
    ReviewedFunctionDefinition review;
    review.proposal = discover_function(editor.draft(), image, Rva{0x1000});
    review.definition.start = Rva{0x1000}; review.definition.end = review.proposal.primary.end;
    review.definition.module_id = "module"; review.definition.section_id = "text"; review.definition.name = "switch_function";
    require(promote_function_proposal(editor, image, review).changed, "The proposal changed nothing");
}

void reviewed_discovery_is_atomic_and_reload_safe()
{
    const auto image = parse_pe(testing::switch_bytes());
    const auto project = testing::discovery_project(image);
    TemporaryDirectory temporary;
    save_project_new(project, temporary.path / "project");
    ProjectEditor editor(load_project_snapshot(temporary.path / "project"));
    ReviewedFunctionDefinition review;
    review.proposal = discover_function(editor.draft(), image, Rva{0x1000});
    review.definition.start = Rva{0x1000}; review.definition.end = review.proposal.primary.end;
    review.definition.module_id = "module"; review.definition.section_id = "text"; review.definition.name = "switch_function";
    const auto result = promote_function_proposal(editor, image, review);
    require(result.changed && editor.draft().contributions.size() == 1 && editor.draft().symbols.size() == 1
        && editor.draft().references.size() == 3 && editor.undo_labels().size() == 1,
        "Reviewed promotion split inline tables or spread definitions/scanning across undo groups");
    require(editor.draft().contributions[0].kind == SectionKind::Code && editor.draft().contributions[0].size == 0x28
        && !editor.draft().symbols[0].size, "Promotion confused function size with original storage ownership");
    for (const auto& reference : editor.draft().references) require(reference.state == ReferenceState::Accepted,
        "Promotion did not store code relocations");
    require(editor.undo() && editor.draft().contributions.empty() && editor.draft().references.empty()
        && editor.draft().symbols.empty() && !editor.is_dirty(), "Undo left promoted ownership or candidates behind");
    require(editor.redo() && editor.draft().references.size() == 3, "Redo failed to restore the entire proposal group");
    save_project_new(editor.draft(), temporary.path / "reloaded");
    const auto reopened = load_project(temporary.path / "reloaded");
    Listing listing(reopened, &image);
    require(listing.page(Rva{0x1023}, 1).rows[0].inline_table && reopened.contributions.size() == 1,
        "Reload lost table interpretation or duplicated owners");
    require(editor.undo(), "Cannot return to unowned layout");
    review.definition.module_id = "missing";
    try { (void)promote_function_proposal(editor, image, review); throw std::runtime_error("Invalid promotion was accepted"); }
    catch (const ValidationError&) {}
    require(editor.draft().contributions.empty() && editor.draft().references.empty() && !editor.is_dirty(),
        "Failed grouped promotion changed the draft");
    review.definition.module_id = "module";
    editor.apply("Set a new function boundary", [](Project& draft) {
        draft.symbols.push_back({"boundary", "boundary", {}, {}, Rva{0x1010}, SymbolBinding::External, SymbolKind::Function});
    });
    rejects(QueryErrorCode::InvalidDefinition, [&] { promote_function_proposal(editor, image, review); });
    require(editor.draft().contributions.empty(), "Stale proposal claimed bytes across a new function boundary");
}

void detached_short_edges_roll_back_and_rel32_survives_reload()
{
    for (const auto short_edge : {true, false}) {
        auto bytes = testing::switch_bytes();
        std::fill(bytes.begin() + 0x200, bytes.begin() + 0x400, std::byte{0xcc});
        bytes[0x200] = std::byte{0xc3};
        bytes[0x220] = short_edge ? std::byte{0xeb} : std::byte{0xe9};
        if (short_edge) bytes[0x221] = std::byte{0xde}; else testing::put32(bytes, 0x221, 0xffffffdbu);
        const auto image = parse_pe(bytes); auto project = testing::discovery_project(image);
        TemporaryDirectory temporary; save_project_new(project, temporary.path / "project");
        ProjectEditor editor(load_project_snapshot(temporary.path / "project"));
        ReviewedFunctionDefinition review;
        review.proposal = discover_function(editor.draft(), image, Rva{0x1020});
        review.definition.start = Rva{0x1020}; review.definition.end = review.proposal.primary.end;
        review.definition.module_id = "module"; review.definition.section_id = "text"; review.definition.name = "detached";
        review.review_uncertainty = true; review.detached_roots = {Rva{0x1000}};
        if (short_edge) {
            try { promote_function_proposal(editor, image, review); throw std::runtime_error("Detached short edge was promoted"); }
            catch (const ValidationError&) {}
            require(editor.draft().contributions.empty() && editor.draft().symbols.empty()
                && editor.draft().references.empty() && !editor.is_dirty(), "Short-edge refusal left partial ownership");
        } else {
            const auto made = promote_function_proposal(editor, image, review);
            require(made.changed && editor.draft().contributions.size() == 2 && editor.draft().references.size() == 1,
                "Reviewed detached REL32 allocation was not represented");
            require(editor.draft().references[0].kind == RelocationKind::Rel32
                && editor.draft().references[0].target_id.starts_with("anchor:"), "Detached dependency did not use a contribution anchor");
            require(editor.draft().references[0].state == ReferenceState::Accepted, "Detached code link is undecided");
            save_project_new(editor.draft(), temporary.path / "reloaded");
            const auto reopened = load_project(temporary.path / "reloaded");
            const auto diagnostics = check_project(reopened, "module", &image);
            require(std::ranges::none_of(diagnostics, [](const auto& d) { return d.severity == Severity::Error; }),
                "Reload lost a representable detached REL32 layout");
            require(build_export_plan(reopened, "module", image).sections().size() == 2, "Detached export duplicated or dropped allocation storage");
        }
    }
}

void existing_function_attachment_preserves_identity()
{
    const auto image = parse_pe(testing::switch_bytes());
    auto p = testing::discovery_project(image);
    p.symbols.push_back({"existing", "manual-name", "manual-display", {}, Rva{0x1000}, SymbolBinding::External,
        SymbolKind::Function, 7, {}, "catalog", "manual-source:1"});
    p.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
        {{"manual-source", "Manual", image.sha256(), "2"}, {"named-source", "Imported", image.sha256(), "4"}}}};
    p.references.push_back({"inbound", {}, Rva{0x2100}, RelocationKind::Dir32, "existing", -1, Rva{0x1000}, ReferenceState::Rejected, "manual-source:2"});
    p.references.push_back({"imported-table", {}, Rva{0x1020}, RelocationKind::Dir32, "existing", 16,
        Rva{0x1010}, ReferenceState::Rejected, "named-source:3"});
    p.references.push_back({"outside", {}, Rva{0x2104}, RelocationKind::Dir32, "existing", 0,
        Rva{0x1000}, ReferenceState::Unresolved, "named-source:4"});
    TemporaryDirectory temporary; save_project_new(p, temporary.path / "p");
    ProjectEditor editor(load_project_snapshot(temporary.path / "p"));
    ReviewedFunctionDefinition review;
    review.proposal = discover_function(editor.draft(), image, Rva{0x1000});
    review.definition.start = Rva{0x1000}; review.definition.end = review.proposal.primary.end;
    review.definition.module_id = "module"; review.definition.section_id = "text";
    review.definition.name = "DoNotRename"; review.definition.size = 99; review.definition.binding = SymbolBinding::Local;
    review.existing_symbol_id = "existing";
    const auto attached = promote_function_proposal(editor, image, review);
    require(attached.symbol_id == "existing" && editor.draft().symbols.size() == 1, "Attachment recreated or replaced the symbol");
    const auto& symbol = editor.draft().symbols[0];
    require(symbol.name == "manual-name" && symbol.display_name == "manual-display" && symbol.size == 7
        && symbol.binding == SymbolBinding::External && symbol.catalog_id == "catalog" && symbol.provenance == "manual-source:1"
        && symbol.rva == Rva{0x1000} && symbol.contribution_id == attached.contribution_id,
        "Attachment modified fields besides contribution_id");
    const auto imported = std::ranges::find(editor.draft().references, "imported-table", &ProjectReference::id);
    require(imported != editor.draft().references.end() && imported->contribution_id == attached.contribution_id
        && imported->state == ReferenceState::Rejected && imported->target_id == "existing" && imported->addend == 16
        && imported->observed_target == Rva{0x1010} && imported->provenance == "named-source:3",
        "Attachment replaced, accepted or rebound an ownerless imported field");
    require(std::ranges::count(editor.draft().references, Rva{0x1020}, &ProjectReference::source) == 1,
        "Assignment scanning duplicated an imported physical field");
    const auto inbound = std::ranges::find(editor.draft().references, "inbound", &ProjectReference::id);
    const auto outside = std::ranges::find(editor.draft().references, "outside", &ProjectReference::id);
    require(inbound != editor.draft().references.end() && inbound->contribution_id.empty()
        && inbound->source == Rva{0x2100} && inbound->kind == RelocationKind::Dir32
        && inbound->target_id == "existing" && inbound->addend == -1 && inbound->observed_target == Rva{0x1000}
        && inbound->state == ReferenceState::Rejected && inbound->provenance == "manual-source:2"
        && outside != editor.draft().references.end() && outside->contribution_id.empty()
        && outside->source == Rva{0x2104} && outside->kind == RelocationKind::Dir32
        && outside->target_id == "existing" && outside->addend == 0 && outside->observed_target == Rva{0x1000}
        && outside->state == ReferenceState::Unresolved && outside->provenance == "named-source:4",
        "Attachment changed inbound or outside reference ownership/intent");
    require(editor.undo() && editor.draft().contributions.empty() && editor.draft().references.size() == 3
        && std::ranges::find(editor.draft().references, "imported-table", &ProjectReference::id)->contribution_id.empty()
        && editor.draft().symbols[0].contribution_id.empty(),
        "Undo left a partial attachment");
    for (const auto kind : {0, 1, 2}) {
        auto invalid_review = review;
        if (kind == 0) invalid_review.existing_symbol_id = "missing";
        if (kind == 1) editor.apply("Change kind", [](Project& d) { d.symbols[0].kind = SymbolKind::Data; });
        if (kind == 2) editor.apply("Change entry", [](Project& d) { d.symbols[0].rva = Rva{0x1001}; });
        rejects(QueryErrorCode::InvalidDefinition, [&] { promote_function_proposal(editor, image, invalid_review); });
        require(editor.draft().contributions.empty(), "Invalid existing symbol acquired ownership");
        if (kind) require(editor.undo(), "Cannot restore invalid symbol probe");
    }
    ProjectQueries queries(editor.draft()); SymbolQuery query; query.unassigned = true;
    require(queries.symbols(query).total == 1 && queries.symbols(query, {}, [](const auto& s) { return s.catalog_id == "catalog"; }).total == 1,
        "Unassigned/predicate paging did not filter native identities");
    query.unassigned = false; require(queries.symbols(query).total == 0, "Assigned filter included ownerless symbol");
}

void large_catalog_paging()
{
    constexpr std::size_t count = 130000;
    auto p = fixture();
    p.image.image_size = 0x100000;
    p.contributions = {{"large-owner", "module-a", "section-b", Rva{0x2000}, count * 4, SectionKind::Data}};
    p.symbols.clear(); p.references.clear(); p.extra_tables.clear(); p.diagnostics.clear();
    p.symbols.reserve(count); p.references.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto number = std::to_string(1000000 + i).substr(1);
        const auto address = Rva{static_cast<std::uint32_t>(0x2000 + i * 4)};
        p.symbols.push_back({"large-s" + number, "Repeated", {}, i % 13 ? "large-owner" : "",
            i % 13 ? std::optional<Rva>{address} : std::nullopt});
        p.references.push_back({"large-r" + number, "large-owner", address, RelocationKind::Dir32,
            "large-s000001", 0, {}, i % 2 ? ReferenceState::Accepted : ReferenceState::Unresolved});
    }
    std::ranges::reverse(p.symbols); std::ranges::reverse(p.references);
    ProjectQueries queries(p);
    SymbolQuery symbols; symbols.name = "repeated"; symbols.order = CatalogOrder::Name;
    std::size_t offset = 0;
    std::string previous;
    for (;;) {
        const auto page = queries.symbols(symbols, {offset, 256});
        require(page.total == count && page.entries.size() <= 256, "Large symbol search was capped or unbounded");
        for (const auto& symbol : page.entries) {
            require(previous.empty() || previous < symbol.id, "Large name/ID ordering changed between pages");
            previous = symbol.id;
        }
        offset += page.entries.size();
        if (!page.next_offset) break;
        require(*page.next_offset == offset, "Large symbol next offset changed");
    }
    require(offset == count, "Large symbol catalog omitted a page");
    const auto tail = queries.symbols(symbols, {count - 1, 256});
    require(tail.entries.size() == 1 && !tail.next_offset, "Large tail page changed");
    symbols.order = CatalogOrder::Address;
    const auto last = queries.symbols(symbols, {count - 1, 1});
    require(!last.entries.at(0).rva, "Unknown addresses were not sorted after known addresses");
    symbols.module_id = "module-a";
    const auto known_total = count - (count + 12) / 13;
    require(queries.symbols(symbols).total == known_total, "Large module scope included unowned symbols");
    ReferenceCatalogQuery references; references.state = ReferenceState::Accepted;
    references.module_id = "module-a";
    offset = 0;
    std::uint32_t previous_source = 0;
    for (;;) {
        const auto page = queries.references(references, {offset, 256});
        require(page.total == count / 2 && page.entries.size() <= 256, "Large reference state query changed");
        for (const auto& reference : page.entries) {
            require(reference.reference.source.value > previous_source, "Large source ordering changed between pages");
            previous_source = reference.reference.source.value;
        }
        offset += page.entries.size();
        if (!page.next_offset) break;
        require(*page.next_offset == offset, "Large reference next offset changed");
    }
    require(offset == count / 2, "Large reference catalog omitted matches");
    references.section_id = "missing";
    rejects(QueryErrorCode::NotFound, [&] { queries.references(references); });
    symbols.order = static_cast<CatalogOrder>(99);
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols(symbols); });
    symbols = {}; symbols.address.begin = Rva{4}; symbols.address.end = 3;
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.symbols(symbols); });
    rejects(QueryErrorCode::InvalidQuery, [&] { queries.modules({}, {std::numeric_limits<std::size_t>::max(), 256}); });
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--inspection-summary-tests") {
            inspection_reference_summaries_and_allocation_bound(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--rebind-preview-tests") {
            indexed_rebind_preview_oracle_and_allocation_bound(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--reference-decision-tests") {
            explicit_reference_decisions_are_atomic_and_bounded(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--symbol-address-tests") {
            exact_symbol_addresses_are_indexed_and_reset(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--contribution-neighbor-tests") {
            contribution_neighbors_preserve_original_order(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--reference-binding-tests") {
            reference_binding_is_retained_and_bounded(); return 0;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"reference_binding_is_retained_and_bounded", reference_binding_is_retained_and_bounded},
        {"catalogs_and_scopes", catalogs_and_scopes},
        {"module_summary_edges", module_summary_edges},
        {"inspections_and_image_identity", inspections_and_image_identity},
        {"contribution_neighbors_preserve_original_order", contribution_neighbors_preserve_original_order},
        {"inspection_reference_summaries_and_allocation_bound", inspection_reference_summaries_and_allocation_bound},
        {"indexed_rebind_preview_oracle_and_allocation_bound", indexed_rebind_preview_oracle_and_allocation_bound},
        {"explicit_reference_decisions_are_atomic_and_bounded", explicit_reference_decisions_are_atomic_and_bounded},
        {"exact_symbol_addresses_are_indexed_and_reset", exact_symbol_addresses_are_indexed_and_reset},
        {"atomic_definitions", atomic_definitions},
        {"definitions_in_a_section_with_a_claim_use_the_original", definitions_in_a_section_with_a_claim_use_the_original},
        {"reviewed_discovery_is_atomic_and_reload_safe", reviewed_discovery_is_atomic_and_reload_safe},
        {"detached_short_edges_roll_back_and_rel32_survives_reload", detached_short_edges_roll_back_and_rel32_survives_reload},
        {"existing_function_attachment_preserves_identity", existing_function_attachment_preserves_identity},
        {"large_catalog_paging", large_catalog_paging},
    });
}
