#include "code_layout_fixture.hpp"
#include "code_analysis.hpp"
#include "code_metadata.hpp"
#include "diffzilla/listing.hpp"
#include "../tools/allocation_counter.hpp"
#include <future>
#include <chrono>
#include <atomic>
#include "discovery_fixture.hpp"
#include <algorithm>
#include <bit>
#include <iostream>
#include <stdexcept>
#include <stop_token>
#include <tuple>
#include "test_case.hpp"

using namespace diffzilla;
using namespace diffzilla::detail;
namespace {
using ::diffzilla::test::require;
void intervals_match_independent_scans()
{
    Project p;
    for (std::size_t i = 0; i < 256; ++i)
        p.contributions.push_back({std::to_string(i), {}, {}, Rva{static_cast<std::uint32_t>(i*37%301)},
                                   i%7 ? i*11%89 : 0, SectionKind::Data});
    p.contributions.push_back({"wide", {}, {}, Rva{0}, std::uint64_t{1}<<32, SectionKind::Code});
    p.contributions.push_back({"last", {}, {}, Rva{0xffffffffu}, 1, SectionKind::Data});
    CodeMetadataIndex index(p);
    for (const auto start : {0ull,1ull,16ull,100ull,200ull,300ull,390ull,0xffffffffull}) {
        for (const auto length : {1u,2u,15u,500u}) {
            const auto end = start + length;
            std::vector<std::size_t> expected;
            for (std::size_t i=0; i<p.contributions.size(); ++i) {
                const auto& c=p.contributions[i];
                if (c.size && c.rva.value<end && std::uint64_t{c.rva.value}+c.size>start) expected.push_back(i);
            }
            std::ranges::sort(expected,[&](auto a,auto b) {
                return std::tie(p.contributions[a].rva.value,a)<std::tie(p.contributions[b].rva.value,b);
            });
            require(index.query(start,end)==expected,"listing interval result/order differs from linear oracle");
            for (const auto excluded : {std::size_t{0},std::size_t{127},p.contributions.size()-1}) {
                const auto* owner=&p.contributions[excluded];
                const bool oracle=std::ranges::any_of(p.contributions,[&](const auto& c) {
                    return &c!=owner && c.rva.value<end && std::uint64_t{c.rva.value}+c.size>start;
                });
                require(index.overlaps_other(start,end,owner)==oracle,"analysis strict endpoint/exclusion differs");
            }
        }
        std::size_t count=0; const Contribution* owner=nullptr;
        std::optional<std::uint32_t> next;
        for (const auto& c:p.contributions) {
            if (c.rva.value<=start && std::uint64_t{c.rva.value}+c.size>start) {++count;owner=&c;}
            if (c.rva.value>start && (!next || c.rva.value<*next)) next=c.rva.value;
        }
        const auto claims=index.claims(static_cast<std::uint32_t>(start));
        require(claims.count==std::min(count,std::size_t{2}),"ownership ambiguity count differs");
        if (count==1) require(claims.owner==owner,"unique owner differs");
        require(index.next_contribution(static_cast<std::uint32_t>(start))==next,"next allocation differs");
    }
    // Empty markers have no listing rows but retain the analyzer's strict
    // intersection semantics when they sit inside a multi-byte instruction.
    Project empty;empty.contributions={{"marker",{},{},Rva{11},0,SectionKind::Data}};
    CodeMetadataIndex marker(empty);
    require(marker.query(10,12).empty() && marker.claims(11).count==0,"empty marker became an allocation");
    require(marker.overlaps_other(10,12,nullptr),"interior empty-marker conflict changed");
}
void contribution_starts_match_linear_oracles()
{
    Project project;
    for (std::size_t i = 0; i < 512; ++i)
        project.contributions.push_back({"start-" + std::to_string(i), {}, {},
            Rva{static_cast<std::uint32_t>(i * 37 % 301)}, i % 3 ? i % 19 + 1 : 0, SectionKind::Data});
    project.contributions.push_back({"highest", {}, {}, Rva{0xffffffffu}, 1, SectionKind::Data});
    auto root = std::make_shared<CodeMetadataIndex>(project, nullptr, CodeMetadataFunctions::Omit);
    const auto enriched = prepare_function_metadata(root);
    for (const auto address : {0ull, 1ull, 11ull, 128ull, 300ull, 301ull, 0xffffffffull, 0x100000000ull, 0xffffffffffffffffull}) {
        const auto found = std::ranges::find_if(project.contributions, [&](const Contribution& value) {
            return value.size && value.rva.value == address;
        });
        const auto* expected = found == project.contributions.end() ? nullptr : &*found;
        require(root->first_starting_at(address) == expected, "exact-start lookup differs from original input-order scan");
        require(enriched->first_starting_at(address) == expected, "function enrichment lost exact-start ownership");
    }
    Project empty; CodeMetadataIndex no_entries(empty, nullptr, CodeMetadataFunctions::Omit);
    require(!no_entries.first_starting_at(0), "empty contribution index returned a start");
    for (const unsigned population : {64u, 4096u, 1048576u}) {
        Project p; p.contributions.reserve(population + 3);
        p.contributions.push_back({"wide-prefix", {}, {}, Rva{0}, std::uint64_t{1} << 32, SectionKind::Data});
        for (unsigned i = 0; i < population; ++i)
            p.contributions.push_back({"marker-" + std::to_string(i), {}, {}, Rva{i % 2 ? 3000u : 1000u}, 0, SectionKind::Data});
        p.contributions.push_back({"chosen", {}, {}, Rva{1000}, 1, SectionKind::Data});
        p.contributions.push_back({"later", {}, {}, Rva{5000}, 1, SectionKind::Data});
        CodeMetadataIndex index(p, nullptr, CodeMetadataFunctions::Omit);
        ContributionStartWork present, missing;
        benchmark::begin_allocations();
        const auto* found = index.first_starting_at(1000, &present);
        const auto* absent = index.first_starting_at(3000, &missing);
        const auto allocations = benchmark::end_allocations();
        require(found == &p.contributions[population + 1] && !absent, "empty markers or spanning owners changed exact-start selection");
        const auto bits = static_cast<std::size_t>(std::bit_width(p.contributions.size())) + 1;
        require(present.comparisons <= 2 * bits && missing.comparisons <= 2 * bits, "exact-start search comparisons are not logarithmic");
        require(present.nodes <= 12 * bits && missing.nodes <= 12 * bits, "exact-start empty-marker work still scans the population");
        require(allocations.calls == 0 && allocations.requested_bytes == 0, "retained exact-start lookup allocates per request");
        std::cout << "{\"start_population\":" << population << ",\"present_comparisons\":" << present.comparisons
                  << ",\"present_nodes\":" << present.nodes << ",\"missing_comparisons\":" << missing.comparisons
                  << ",\"missing_nodes\":" << missing.nodes << "}\n";
    }
}
void unique_owner_work_is_bounded()
{
    for (const unsigned population : {64u, 4096u, 1048576u}) {
        Project project; project.contributions.reserve(population);
        for (unsigned i = 0; i < population; ++i)
            project.contributions.push_back({"overlap-" + std::to_string(i), {}, {}, Rva{1000}, 1, SectionKind::Data});
        CodeMetadataIndex metadata(project, nullptr, CodeMetadataFunctions::Omit);
        CodeMetadataWork work;
        benchmark::begin_allocations(); const auto claims = metadata.claims(1000, &work);
        const auto allocations = benchmark::end_allocations();
        const auto bits = static_cast<std::size_t>(std::bit_width(project.contributions.size())) + 1;
        require(claims.count == 2, "unique-owner lookup did not stop after proving ambiguity");
        require(work.interval_nodes <= 8 * bits, "unique-owner command lookup enumerates overlapping owners");
        require(allocations.calls == 0 && allocations.requested_bytes == 0, "unique-owner claim lookup allocates per read");
        std::cout << "{\"owner_population\":" << population << ",\"interval_nodes\":" << work.interval_nodes << "}\n";
    }
}
void first_owner_order_matches_oracles_and_is_bounded()
{
    Project project;
    for (unsigned i = 0; i < 512; ++i)
        project.contributions.push_back({"owner-" + std::to_string(512 - i), {}, {},
            Rva{i * 37 % 31}, i % 5 ? i % 47 + 1 : 0, SectionKind::Data});
    project.contributions.push_back({"highest", {}, {}, Rva{0xffffffffu}, 1, SectionKind::Data});
    auto root = std::make_shared<CodeMetadataIndex>(project, nullptr, CodeMetadataFunctions::Omit);
    FirstOwnerIndex index(prepare_function_metadata(root));
    for (unsigned point = 0; point < 100; ++point) {
        const Contribution* expected = nullptr;
        for (const auto& value : project.contributions)
            if (point >= value.rva.value && std::uint64_t{point - value.rva.value} < value.size
                && (!expected || std::tie(value.rva.value, value.id) < std::tie(expected->rva.value, expected->id))) expected = &value;
        require(index.first_at(point) == expected, "first owner differs from RVA/ID linear oracle");
    }
    require(index.first_at(0xffffffffu) == &project.contributions.back(), "first owner lost the last RVA byte");
    std::weak_ptr<const CodeMetadataIndex> weak = root; root.reset(); require(!weak.expired(), "owner ordering lost its metadata lease");
    bool refused = false; try { FirstOwnerIndex invalid(nullptr); } catch (const ValidationError&) { refused = true; }
    require(refused, "owner ordering accepted a missing root");
    std::vector<benchmark::AllocationCounts> unique_allocations;
    for (const unsigned population : {64u, 4096u, 1048576u}) {
        Project p; p.contributions.reserve(population);
        for (unsigned i = 0; i < population; ++i)
            p.contributions.push_back({"owner-" + std::to_string(population - i), {}, {}, Rva{1000}, i % 3 ? 100u : 1u, SectionKind::Data});
        auto metadata = std::make_shared<CodeMetadataIndex>(p, nullptr, CodeMetadataFunctions::Omit);
        std::optional<FirstOwnerIndex> ordered;
        benchmark::begin_allocations(); ordered.emplace(metadata); const auto preparation = benchmark::end_allocations();
        require(ordered->storage_bytes() <= 128, "retained owner frontier capacity scales with dominated records");
        require(ordered->groups() == 1 && ordered->entries() == 2, "same-start owner frontier retained dominated records");
        require(preparation.requested_bytes >= population * 2 * sizeof(std::size_t)
                    && preparation.requested_bytes <= population * 2 * sizeof(std::size_t) + ordered->storage_bytes() + 512,
                "owner frontier scratch/retained allocations exceed the accounted bound");
        for (const auto point : {1000u, 1050u, 1099u, 1100u}) {
            const Contribution* expected = nullptr;
            for (const auto& value : p.contributions)
                if (std::uint64_t{point - value.rva.value} < value.size && (!expected || value.id < expected->id)) expected = &value;
            FirstOwnerWork work; benchmark::begin_allocations(); const auto* actual = ordered->first_at(point, &work);
            const auto allocations = benchmark::end_allocations();
            require(actual == expected, "prefix maxima selected an expired or wrong-ID owner");
            const auto bits = static_cast<std::size_t>(std::bit_width(p.contributions.size())) + 1;
            require(work.interval_nodes <= 8 * bits && work.prefix_comparisons <= 2 * bits && work.group_comparisons <= 1,
                    "first owner still enumerates overlapping aliases");
            require(allocations.calls == 0, "first owner lookup allocates per read");
            if (point == 1050) std::cout << "{\"first_owner_population\":" << population << ",\"tree_nodes\":" << work.interval_nodes
                << ",\"prefix_comparisons\":" << work.prefix_comparisons << ",\"storage_bytes\":" << ordered->storage_bytes() << "}\n";
        }
        if (population == 4096) {
            NativeTaskControl control; control.progress = [](const NativeTaskProgress& value) {
                if (value.phase == "listing-owner-order-index" && value.completed >= 256) throw TaskCancelled{};
            };
            bool cancelled = false; try { FirstOwnerIndex cancelled_index(metadata, &control); } catch (const TaskCancelled&) { cancelled = true; }
            require(cancelled, "owner-order preparation ignored cancellation");
            FirstOwnerIndex retry(metadata); require(retry.first_at(1050) == ordered->first_at(1050), "cancelled preparation changed retry results");
        }
    }
    // A fully nondominated frontier must keep every owner: smaller IDs expire
    // sooner. Test every boundary, then alternate with a heavily compressed
    // group so compaction cannot corrupt the next group's offsets.
    Project frontier;
    for (unsigned i = 0; i < 4096; ++i) {
        auto id = std::to_string(10000 + i);
        frontier.contributions.push_back({id, {}, {}, Rva{1000}, i + 1u, SectionKind::Data});
        frontier.contributions.push_back({"same-" + id, {}, {}, Rva{10000}, 2, SectionKind::Data});
    }
    auto frontier_root = std::make_shared<CodeMetadataIndex>(frontier, nullptr, CodeMetadataFunctions::Omit);
    FirstOwnerIndex frontier_index(frontier_root);
    require(frontier_index.groups() == 2 && frontier_index.entries() == 4097,
            "frontier dropped a possible winner or retained dominated equal extents");
    for (unsigned i = 0; i < 4096; ++i)
        require(frontier_index.first_at(1000 + i) == &frontier.contributions[i * 2],
                "frontier lost an exact expiration boundary");
    require(!frontier_index.first_at(5096) && frontier_index.first_at(10001) == &frontier.contributions[1],
            "compacted group offsets or final endpoint changed");

    for (const unsigned population : {64u, 65536u}) {
        Project p;
        for (unsigned i = 0; i < population; ++i)
            p.contributions.push_back({"unique-" + std::to_string(i), {}, {}, Rva{i * 2}, 1, SectionKind::Data});
        auto metadata = std::make_shared<CodeMetadataIndex>(p, nullptr, CodeMetadataFunctions::Omit);
        std::optional<FirstOwnerIndex> ordered; benchmark::begin_allocations(); ordered.emplace(metadata);
        unique_allocations.push_back(benchmark::end_allocations());
        require(ordered->groups() == 0 && ordered->entries() == 0 && ordered->storage_bytes() == 0,
                "unique owner starts allocate a second population-sized index");
    }
    require(unique_allocations[0].calls == unique_allocations[1].calls && unique_allocations[0].requested_bytes == unique_allocations[1].requested_bytes,
            "owner ordering duplicates unique-start metadata storage");
}
void function_and_reference_indexes_preserve_identity()
{
    Project p;
    p.symbols={{"one","same",{},"a",Rva{20},SymbolBinding::Local,SymbolKind::Function},
               {"two","same",{},"a",Rva{10},SymbolBinding::Local,SymbolKind::Function},
               {"three","same",{},"b",Rva{20},SymbolBinding::Local,SymbolKind::Function},
               {"data","same",{},"a",Rva{15},SymbolBinding::Local,SymbolKind::Data},
               {"missing","same",{},"a",{},SymbolBinding::Local,SymbolKind::Function}};
    bool prepared_functions=false;
    NativeTaskControl control;
    control.progress=[&](const NativeTaskProgress& p) { if(p.phase=="analysis-function-index") prepared_functions=true; };
    CodeMetadataIndex ownership_only(p,&control,CodeMetadataFunctions::Omit);
    require(!prepared_functions,"ownership-only listing preparation scanned the symbol table");
    bool refused=false;try{(void)ownership_only.function_roots("a");}catch(const ValidationError&){refused=true;}
    require(refused,"missing function capability silently returned incomplete metadata");
    CodeMetadataIndex index(p);
    const auto roots=index.function_roots("a");
    require(roots.size()==2 && roots[0].value==20 && roots[1].value==10,"owner roots lost input order or identity");
    require(index.function_roots("b").size()==1 && index.function_roots("absent").empty(),"owner root partition differs");
    require(index.known_function(10) && index.known_function(20) && !index.known_function(15),"function-address lookup differs");
    require(index.next_function(10)==std::uint32_t{20} && !index.next_function(20),"strict next-function bound differs");
    for (unsigned i=0;i<50;++i) {
        ProjectReference ref;ref.id=std::to_string(i);ref.source=Rva{i%11};
        ref.kind=i%2 ? RelocationKind::Dir32:RelocationKind::Rel32;
        ref.state=i%3==0 ? ReferenceState::Accepted:i%3==1 ? ReferenceState::Unresolved:ReferenceState::Rejected;
        p.references.push_back(ref);
    }
    CodeReferenceIndex fields(p);
    for(unsigned source=0;source<15;++source) for(auto kind:{RelocationKind::Dir32,RelocationKind::Rel32}) {
        const auto oracle=std::ranges::any_of(p.references,[&](const auto& ref) {
            return ref.source.value==source && ref.kind==kind && ref.state==ReferenceState::Accepted;
        });
        require(fields.accepted(source,kind)==oracle,"accepted-field state/kind lookup differs");
    }
}
void preparation_is_cancellable()
{
    Project p;
    for(unsigned i=0;i<1024;++i) {
        p.contributions.push_back({std::to_string(i),{},{},Rva{i},1,SectionKind::Data});
        p.symbols.push_back({std::to_string(i),{},{},{},Rva{i},SymbolBinding::Local,SymbolKind::Function});
        ProjectReference ref;ref.source=Rva{i};p.references.push_back(ref);
    }
    for(const auto phase:{"analysis-contribution-index","analysis-function-index","analysis-field-index"}) {
        std::stop_source stop;bool reached=false,cancelled=false;
        NativeTaskControl control;control.stop_token=stop.get_token();
        control.progress=[&](const NativeTaskProgress& progress) {
            if(progress.phase==phase && progress.completed==256) {reached=true;stop.request_stop();}
        };
        try {
            if(std::string_view{phase}=="analysis-field-index") {CodeReferenceIndex fields(p,&control);}
            else {CodeMetadataIndex metadata(p,&control);}
        } catch(const TaskCancelled&) {cancelled=true;}
        require(reached && cancelled,"metadata preparation ignored cancellation before completion");
    }
    const auto image=parse_pe(testing::switch_bytes());auto project=testing::discovery_project(image,true);
    std::stop_source stop;stop.request_stop();NativeTaskControl control;control.stop_token=stop.get_token();
    bool cancelled=false;try{(void)discover_function(project,image,Rva{0x1000},{},&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"discovery did uninterruptible metadata preparation");
    auto foreign=testing::discovery_project(image,true);auto metadata=std::make_shared<CodeMetadataIndex>(foreign);
    bool refused=false;try{CodeAnalysis a(project,image,Rva{0x1000},WalkPolicy::Function,{}, {},metadata);}catch(const ValidationError&){refused=true;}
    require(refused,"analysis accepted an index for another project");
}
void semantic_receipts()
{
    for(bool owned:{false,true}) for(bool after:{false,true}) {
        const auto image=parse_pe(testing::switch_bytes(after));auto p=testing::discovery_project(image,owned,after);
        std::cout<<"CASE "<<owned<<' '<<after<<'\n'<<discovery_report(discover_function(p,image,Rva{0x1000}));
    }
}
using testing::layout_bytes;
using testing::layout_project;
struct PreparationCounts {
    unsigned owners=0,contributions=0,functions=0,fields=0;
    void observe(const NativeTaskProgress& p) {
        if(!p.total || !*p.total || p.completed!=*p.total) return;
        if(p.phase=="analysis-owner-index") ++owners;
        if(p.phase=="analysis-contribution-index") ++contributions;
        if(p.phase=="analysis-function-index") ++functions;
        if(p.phase=="analysis-field-index") ++fields;
    }
};
void context_work_gate()
{
    const auto image=parse_pe(layout_bytes(80,false));const auto p=layout_project(image,80,false);
    PreparationCounts counts;NativeTaskControl control;control.progress=[&](const auto& p){counts.observe(p);};
    CodeLayoutContext context(p,image);
    const auto first=context.diagnostics("module",&control),second=context.diagnostics("second",&control);
    require(first.size()==64 && second.size()==64,"module diagnostic caps were merged or changed");
    require(std::ranges::all_of(first,[](const auto& d){return d.code=="code-short-edge" && d.module_id=="module";}),"first module diagnostics changed");
    require(std::ranges::all_of(second,[](const auto& d){return d.code=="code-short-edge" && d.module_id=="second";}),"second module diagnostics changed");
    std::cout<<"{\"module_diagnostics\":128,\"contribution_preparations\":"<<counts.contributions
             <<",\"function_preparations\":"<<counts.functions<<",\"owner_candidates\":"<<context.work().owner_candidates<<"}\n";
    require(counts.contributions==1 && counts.functions==1,"module checks rebuilt shared metadata");
    require(context.work().owner_candidates==160,"module owner selection still scans unrelated contributions");
    require(counts.fields==0,"short-edge checks prepared unused relocation metadata");
    PreparationCounts full;control.progress=[&](const auto& p){full.observe(p);};
    const auto all=check_project(p,{},&image,&control);
    require(std::ranges::count(all,std::string("code-short-edge"),&Diagnostic::code)==128,"whole-project check lost a module diagnostic cap");
    require(full.contributions==1 && full.functions==1,"whole-project checks did not reuse their context");
    const auto near_image=parse_pe(layout_bytes(3,true));const auto near=layout_project(near_image,3,true);
    CodeLayoutContext fields(near,near_image);PreparationCounts field_counts;control.progress=[&](const auto& p){field_counts.observe(p);};
    require(fields.diagnostics("module",&control).size()==3 && fields.diagnostics("second",&control).size()==3,"REL32 field diagnostics changed");
    require(field_counts.fields==1,"accepted-field metadata was not shared across modules");
}
void context_selection_cancel_and_retry()
{
    const auto image=parse_pe(layout_bytes(80,false));const auto p=layout_project(image,80,false);
    const auto empty=testing::discovery_project(image);CodeLayoutContext no_owners(empty,image);
    std::size_t progress_calls=0;NativeTaskControl empty_control;
    empty_control.progress=[&](const NativeTaskProgress&){++progress_calls;};
    require(no_owners.diagnostics("module",&empty_control).empty() && progress_calls==0,
            "empty projects prepared owners or emitted unused progress");
    CodeLayoutContext context(p,image);
    std::vector<StableId> selected{"code-79","code-1","code-79","missing","code-81"};
    auto rows=context.diagnostics("module",nullptr,selected);
    require(rows.size()==2 && rows[0].entity_id=="code-1" && rows[1].entity_id=="code-79","owner selection lost source order, deduplication or module scope");
    require(context.diagnostics("missing-module").empty(),"unknown module selected other owners");
    const auto boundaries=context.diagnostics("module",nullptr,selected,CodeLayoutChecks::AllocationBoundaries);
    require(boundaries.size()==rows.size(),"allocation-boundary selection changed");
    CodeLayoutContext retry(p,image);std::stop_source stop;NativeTaskControl control;control.stop_token=stop.get_token();
    control.progress=[&](const NativeTaskProgress& progress){if(progress.phase=="analysis-owner-index" && progress.completed==256)stop.request_stop();};
    bool cancelled=false;try{(void)retry.diagnostics("module",&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"owner preparation ignored cancellation");
    require(retry.diagnostics("module").size()==64 && retry.diagnostics("second").size()==64,"cancelled preparation published a partial owner index");
    control.progress={};cancelled=false;try{(void)retry.diagnostics("second",&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"cached context ignored cancellation");
    CodeLayoutContext pinned(p,image);std::string module="module";bool mutated=false;
    selected={"code-1","code-79"};control.stop_token={};
    control.progress=[&](const NativeTaskProgress&){if(!mutated){mutated=true;selected.clear();selected.shrink_to_fit();module="second";}};
    rows=pinned.diagnostics(module,&control,selected);
    require(mutated && rows.size()==2 && rows[0].module_id=="module" && rows[1].entity_id=="code-79","progress callbacks changed pinned owner selectors");
}
void layout_semantic_receipts()
{
    for(bool near:{false,true}) {
        const auto image=parse_pe(layout_bytes(near?3:80,near));const auto p=layout_project(image,near?3:80,near);
        for(const auto module:{"module","second","missing-module"}) {
            std::cout<<"MODULE "<<near<<' '<<module<<'\n';
            for(const auto& d:code_layout_diagnostics(p,image,module))
                std::cout<<static_cast<int>(d.severity)<<'|'<<d.code<<'|'<<d.entity_id<<'|'<<d.module_id<<'|'<<d.message<<'\n';
        }
        std::vector<StableId> selected{"code-3","missing","code-1","code-3"};
        for(const auto& d:code_layout_diagnostics(p,image,{},nullptr,selected))
            std::cout<<"SELECTED|"<<d.code<<'|'<<d.entity_id<<'|'<<d.module_id<<'|'<<d.message<<'\n';
        for(const auto& d:check_project(p,{},&image))
            std::cout<<"CHECK|"<<static_cast<int>(d.severity)<<'|'<<d.code<<'|'<<d.entity_id<<'|'<<d.module_id<<'|'<<d.message<<'\n';
    }
}
void enrichment_shares_ownership()
{
    const auto image=parse_pe(testing::switch_bytes());const auto p=testing::discovery_project(image,true);
    auto root=std::make_shared<CodeMetadataIndex>(p,nullptr,CodeMetadataFunctions::Omit);
    std::weak_ptr<const CodeMetadataIndex> weak=root;
    PreparationCounts counts;NativeTaskControl control;control.progress=[&](const auto& progress){counts.observe(progress);};
    auto functions=prepare_function_metadata(root,&control);
    require(counts.contributions==0 && counts.functions==1,"function enrichment rebuilt ownership or omitted functions");
    require(functions->claims(0x1000).owner==root->claims(0x1000).owner,"enrichment changed owner identity");
    require(functions->query(0x1000,0x1001)==root->query(0x1000,0x1001),"enrichment changed interval queries");
    require(functions->next_contribution(0xfff)==root->next_contribution(0xfff),"enrichment lost next allocation");
    require(functions->starts_other(0x1000,"missing")==root->starts_other(0x1000,"missing"),"enrichment lost allocation starts");
    root.reset();require(!weak.expired(),"function capability lost its ownership root");
    require(functions->known_function(0x1000),"enrichment lost function lookup");
    const auto again=prepare_function_metadata(functions,&control);
    require(again.get()==functions.get() && counts.functions==1,"enrichment created a repeated parent chain");
    functions.reset();require(!weak.expired(),"copied function handle lost ownership");
}
void enrichment_allocation_gate()
{
    const auto image=parse_pe(testing::switch_bytes());
    std::vector<benchmark::AllocationCounts> enriched,rebuilt;
    const auto measure=[](auto&& operation) {
        benchmark::begin_allocations();
        try{operation();}catch(...){(void)benchmark::end_allocations();throw;}
        return benchmark::end_allocations();
    };
    for(const unsigned population:{64u,65536u}) {
        auto p=testing::discovery_project(image,true);
        for(unsigned i=0;i<population;++i)p.contributions.push_back({"metadata-"+std::to_string(i),"module","text",Rva{0x1100},1,SectionKind::Data});
        auto ownership=std::make_shared<CodeMetadataIndex>(p,nullptr,CodeMetadataFunctions::Omit);
        std::shared_ptr<const CodeMetadataIndex> functions,copy;
        enriched.push_back(measure([&]{functions=prepare_function_metadata(ownership);}));
        rebuilt.push_back(measure([&]{copy=std::make_shared<CodeMetadataIndex>(p);}));
        require(functions->known_function(0x1000) && copy->known_function(0x1000),"allocation controls lost function facts");
        std::cout<<"{\"enrichment_population\":"<<population<<",\"enrichment_bytes\":"<<enriched.back().requested_bytes
                 <<",\"full_index_bytes\":"<<rebuilt.back().requested_bytes<<"}\n";
    }
    require(enriched[0].requested_bytes==enriched[1].requested_bytes && enriched[0].calls==enriched[1].calls,
            "function enrichment copies contribution-sized storage");
    require(rebuilt[1].requested_bytes>rebuilt[0].requested_bytes+1048576,"full contribution-index allocation control is inactive");
}
Project discovery_cache_project(const PeImage& image)
{
    auto p=testing::discovery_project(image,true);
    for(unsigned i=0;i<1024;++i) p.symbols.push_back({"unallocated-"+std::to_string(i),"unallocated_"+std::to_string(i),{},{},{},SymbolBinding::External,SymbolKind::Data});
    return p;
}
void discovery_cache_work_gate()
{
    const auto image=parse_pe(testing::switch_bytes());const auto p=discovery_cache_project(image);
    Listing listing(p,&image);PreparationCounts counts;NativeTaskControl control;control.progress=[&](const auto& progress){counts.observe(progress);};
    const auto first=listing.discover_function(Rva{0x1000},{},&control);
    const auto second=listing.discover_function(Rva{0x1000},{},&control);
    require(discovery_report(first)==discovery_report(second),"cached discovery changed a proposal");
    require(discovery_report(first)==discovery_report(diffzilla::discover_function(p,image,Rva{0x1000})),"cached discovery differs from standalone discovery");
    std::cout<<"{\"discovery_requests\":2,\"contribution_preparations\":"<<counts.contributions<<",\"function_preparations\":"<<counts.functions<<"}\n";
    require(counts.contributions==0 && counts.functions==1,"listing discovery rebuilt retained metadata");
}
void discovery_cache_cancel_reset_and_concurrency()
{
    const auto image=parse_pe(testing::switch_bytes());const auto p=discovery_cache_project(image);
    auto changed=p;changed.symbols.push_back({"other-function","other_function",{},"switch",Rva{0x1010},SymbolBinding::External,SymbolKind::Function,1});
    Listing listing(p,&image);PreparationCounts counts;NativeTaskControl control;
    control.progress=[&](const auto& progress){counts.observe(progress);};
    auto invalid=DiscoveryLimits{};invalid.instructions=0;bool refused=false;
    try{(void)listing.discover_function(Rva{0x1000},invalid,&control);}catch(const ValidationError&){refused=true;}
    require(refused && counts.functions==0 && counts.contributions==0,"invalid request prepared metadata before refusal");
    std::stop_source stop;control.stop_token=stop.get_token();
    control.progress=[&](const NativeTaskProgress& progress){if(progress.phase=="analysis-function-index" && progress.completed==256)stop.request_stop();};
    bool cancelled=false;try{(void)listing.discover_function(Rva{0x1000},{},&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"function preparation ignored cancellation");
    control.stop_token={};control.progress=[&](const auto& progress){counts.observe(progress);};
    const auto retried=listing.discover_function(Rva{0x1000},{},&control);
    require(counts.functions==1 && counts.contributions==0,"cancelled function preparation poisoned the cache");
    require(discovery_report(retried)==discovery_report(diffzilla::discover_function(p,image,Rva{0x1000})),"retry changed proposal bytes");
    control.stop_token=stop.get_token();cancelled=false;
    try{(void)listing.discover_function(Rva{0x1000},{},&control);}catch(const TaskCancelled&){cancelled=true;}
    require(cancelled,"cached discovery ignored cancellation");
    control.stop_token={};listing.reset(changed,&image);counts={};
    const auto reset=listing.discover_function(Rva{0x1000},{},&control);
    require(counts.functions==1 && counts.contributions==0,"reset retained stale function metadata or rebuilt ownership");
    require(discovery_report(reset)==discovery_report(diffzilla::discover_function(changed,image,Rva{0x1000})),"reset cache does not match the new revision");

    Listing concurrent(p,&image);
    std::promise<void> entered,release;auto entered_future=entered.get_future();auto resume=release.get_future().share();
    std::atomic<bool> announced=false;
    auto first=std::async(std::launch::async,[&] {
        NativeTaskControl blocked;
        blocked.progress=[&](const NativeTaskProgress& progress) {
            if(progress.phase=="analysis-function-index" && progress.completed==0 && !announced.exchange(true)) {
                entered.set_value();
                if(resume.wait_for(std::chrono::seconds(5))!=std::future_status::ready)throw std::runtime_error("concurrent preparation release timed out");
            }
        };
        return concurrent.discover_function(Rva{0x1000},{},&blocked);
    });
    struct Release {std::promise<void>& promise;bool done=false;void run(){if(!done){promise.set_value();done=true;}}~Release(){run();}} release_guard{release};
    require(entered_future.wait_for(std::chrono::seconds(5))==std::future_status::ready,"first preparation did not start");
    const auto second=concurrent.discover_function(Rva{0x1000});release_guard.run();const auto one=first.get();
    require(discovery_report(one)==discovery_report(second),"concurrent cache publication changed discovery");
    counts={};(void)concurrent.discover_function(Rva{0x1000},{},&control);
    require(counts.contributions==0 && counts.functions==0,"concurrent publication left the cache unprepared");
}
void work_gate()
{
    for(unsigned population:{64u,16384u}) {
        auto bytes=testing::switch_bytes();std::fill(bytes.begin()+0x200,bytes.begin()+0x280,std::byte{0x90});bytes[0x280]=std::byte{0xc3};
        const auto image=parse_pe(bytes);auto p=testing::discovery_project(image,true);p.contributions[0].size=0x81;
        for(unsigned i=0;i<population;++i) {
            p.contributions.push_back({"unrelated-"+std::to_string(i),"module","text",Rva{0x1100+i%16},1,SectionKind::Data});
            p.symbols.push_back({"unrelated-function-"+std::to_string(i),{},{},{},Rva{0x1190},SymbolBinding::Local,SymbolKind::Function});
        }
        auto metadata=std::make_shared<CodeMetadataIndex>(p);
        CodeAnalysis analysis(p,image,Rva{0x1000},WalkPolicy::Function,{}, {},metadata);
        while(!analysis.advance(1)){}
        const auto instructions=analysis.instructions().size();const auto work=analysis.metadata_work();
        std::cout<<"{\"population\":"<<population<<",\"instructions\":"<<instructions<<",\"interval_nodes\":"<<work.interval_nodes
                 <<",\"function_lookups\":"<<work.function_lookups<<"}\n";
        require(instructions==129 && analysis.result().complete,"unrelated metadata changed discovery result");
        require(work.interval_nodes<=100*(instructions+1),"instruction metadata ownership work still scans the contribution table");
        require(work.function_lookups<=25*(instructions+1),"edge metadata work still scans the symbol table");
    }
}
}
int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            const std::string_view mode=argc>1 ? argv[1]:"";
            if(mode=="--first-owner-work-gate") {first_owner_order_matches_oracles_and_is_bounded();return 0;}
            if(mode=="--unique-owner-work-gate") {unique_owner_work_is_bounded();return 0;}
            if(mode=="--contribution-start-work-gate") {contribution_starts_match_linear_oracles();return 0;}
            if(mode=="--discovery-cache-work-gate") {discovery_cache_work_gate();return 0;}
            if(mode=="--context-work-gate") {context_work_gate();return 0;}
            if(mode=="--layout-semantics") {layout_semantic_receipts();return 0;}
            if(mode=="--work-gate") {work_gate();return 0;}
            if(mode=="--semantics") {semantic_receipts();return 0;}
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"intervals_match_independent_scans", intervals_match_independent_scans},
        {"contribution_starts_match_linear_oracles", contribution_starts_match_linear_oracles},
        {"unique_owner_work_is_bounded", unique_owner_work_is_bounded},
        {"first_owner_order_matches_oracles_and_is_bounded", first_owner_order_matches_oracles_and_is_bounded},
        {"function_and_reference_indexes_preserve_identity", function_and_reference_indexes_preserve_identity},
        {"preparation_is_cancellable", preparation_is_cancellable},
        {"work_gate", work_gate},
        {"context_work_gate", context_work_gate},
        {"context_selection_cancel_and_retry", context_selection_cancel_and_retry},
        {"enrichment_shares_ownership", enrichment_shares_ownership},
        {"enrichment_allocation_gate", enrichment_allocation_gate},
        {"discovery_cache_work_gate", discovery_cache_work_gate},
        {"discovery_cache_cancel_reset_and_concurrency", discovery_cache_cancel_reset_and_concurrency},
    });
}
