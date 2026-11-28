#include "query_fixture.hpp"
#include "diffzilla/query.hpp"
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <thread>
using namespace diffzilla;
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
Project fixture() { return testing::query_fixture(); }
int main() {
    try {
        const auto model=fixture(); ProjectQueries query(model); bool bounded=true; unsigned cases=0;
        {
            ProjectQueries indexed(model); ReferenceCatalogQuery exact; exact.id=model.references.back().id;
            const auto before=indexed.work_stats();
            const auto first_page=indexed.references(exact,{0,1}); const auto first=indexed.work_stats();
            require(first_page.total==1 && first_page.entries.front().reference.id==exact.id,"Exact reference identity changed");
            for(unsigned i=0;i<3;++i) require(indexed.references(exact,{0,1}).total==1,"Reference identity page changed");
            auto missing=exact; missing.id="missing-reference"; bool refused=false;
            try { indexed.references(missing); } catch(const QueryError& error) {
                refused=error.code()==QueryErrorCode::NotFound && std::string(error.what())=="Reference not found: missing-reference";
            }
            require(refused,"Reference identity refusal changed");
            require(indexed.references(exact,{1,1}).entries.empty(),"Reference terminal page changed");
            const auto after=indexed.work_stats();
            bounded=bounded && first.identity_rows-before.identity_rows==model.references.size()
                && after.identity_rows==first.identity_rows && after.candidate_rows==first.candidate_rows;
            std::cout<<"{\"reference_identity_first\":"<<first.identity_rows-before.identity_rows
                     <<",\"reference_identity_later\":"<<after.identity_rows-first.identity_rows<<",\"oracles\":true}\n";
        }
        const auto pages=[&](auto request, auto identify, std::initializer_list<const char*> expected, bool scans=true) {
            const auto before=query.work_stats();
            const auto first=request(PageRequest{0,1}); const auto prepared=query.work_stats();
            require(first.total==expected.size(),"Prepared total differs from independent fixture");
            std::size_t offset=0;
            for (const auto* name : expected) {
                const auto page=request(PageRequest{offset,1});
                require(page.total==expected.size() && page.offset==offset && page.entries.size()==1,"Prepared page framing differs");
                require(identify(page.entries.front())==name,"Prepared ordering/identity differs");
                require(page.next_offset==(offset+1<expected.size() ? std::optional<std::size_t>{offset+1} : std::nullopt),"Prepared continuation differs");
                ++offset;
            }
            const auto empty=request(PageRequest{offset,1});
            require(empty.entries.empty() && empty.total==offset && !empty.next_offset,"Prepared terminal page differs");
            const auto after=query.work_stats();
            bounded=bounded && prepared.prepared_queries==before.prepared_queries+(scans ? 1 : 0)
                && (scans ? prepared.candidate_rows>before.candidate_rows : prepared.candidate_rows==before.candidate_rows)
                && after.prepared_queries==prepared.prepared_queries && after.candidate_rows==prepared.candidate_rows
                && after.identity_rows==prepared.identity_rows;
            std::cout << "{\"case\":" << cases++ << ",\"first_visits\":" << prepared.candidate_rows-before.candidate_rows
                      << ",\"later_visits\":" << after.candidate_rows-prepared.candidate_rows << ",\"oracles\":true}\n";
        };
        const auto identify=[](const auto& row)->const std::string& { return row.id; };
        ModuleQuery modules; modules.name="SaMe";
        pages([&](PageRequest p) { auto result=query.modules(modules,p); modules.name="sAME"; return result; },identify,{"module-a","module-b"});
        SectionQuery sections; sections.name=".TEXT";
        pages([&](PageRequest p) { auto result=query.sections(sections,p); sections.name=".text"; return result; },identify,{"section-a"});
        ContributionQuery contributions; contributions.module_id="module-a";
        pages([&](PageRequest p) { return query.contributions(contributions,p); },identify,{"array","next","source"});
        SymbolQuery symbols; symbols.name="same";
        pages([&](PageRequest p) { auto result=query.symbols(symbols,p); symbols.name="SAME"; return result; },identify,{"s-array","s-next"});
        TypeQuery types; types.name="same";
        pages([&](PageRequest p) { auto result=query.types(types,p); types.name="SAME"; return result; },identify,{"type-a","type-b"});
        DiagnosticQuery diagnostics; diagnostics.message="SAVED";
        pages([&](PageRequest p) { auto result=query.diagnostics(diagnostics,p); diagnostics.message="saved"; return result; },
              [](const Diagnostic& d)->const std::string& { return d.message; },{"Another saved error","A saved warning","A saved error"});
        MetadataQuery metadata; metadata.kind=MetadataKind::Alias; metadata.name="ARRAYALIAS";
        pages([&](PageRequest p) { auto result=query.metadata(metadata,p); metadata.name="arrayalias"; return result; },identify,{"alias-a","alias-b"});
        ReferenceCatalogQuery references; references.id="r-array";
        pages([&](PageRequest p) { return query.references(references,p); },
              [](const ListingReferenceInfo& row)->const std::string& { return row.reference.id; },{"r-array"});
        metadata.kind=MetadataKind::Evidence; metadata.name.clear();
        pages([&](PageRequest p) { return query.metadata(metadata,p); },identify,{"evidence-a","evidence-b"},false);
        metadata.kind=MetadataKind::Range;
        pages([&](PageRequest p) { return query.metadata(metadata,p); },identify,{"range-a","range-b"},false);
        metadata.kind=MetadataKind::Source;
        pages([&](PageRequest p) { return query.metadata(metadata,p); },identify,{"source-other","source-record"},false);
        const auto refuse=[&](auto request) { bool refused=false; try { request(); } catch (const QueryError&) { refused=true; } require(refused,"Invalid cached request accepted"); };
        refuse([&] { query.modules(modules,{0,0}); }); refuse([&] { query.modules(modules,{0,257}); }); refuse([&] { query.modules(modules,{3,1}); });
        auto invalid=modules; invalid.id="missing"; refuse([&] { query.modules(invalid); });
        auto bad_metadata=metadata; bad_metadata.entity_id="s-array"; refuse([&] { query.metadata(bad_metadata); });
        const auto stable=query.work_stats(); require(query.modules(modules).total==2 && query.metadata(metadata).total==2,"Refusal damaged prior result");
        bounded=bounded && query.work_stats().candidate_rows==stable.candidate_rows;
        types.name.clear(); types.bundle="types/a.toml"; require(query.types(types).total==1,"Exact bundle filter changed");
        types.bundle="TYPES/A.TOML"; require(query.types(types).total==0,"Exact bundle key was case folded");
        references.id.clear(); references.relation=ReferenceQuery{}; references.relation->mode=ReferenceQueryMode::SourceFieldsTouching;
        references.relation->begin=Rva{0x2100}; references.relation->end=0x2104; require(query.references(references).total==1,"Reference relation key changed");
        references.relation->begin=Rva{0x2104}; references.relation->end=0x2108; require(query.references(references).entries.front().reference.id=="r-next","Reference relation cache stayed stale");
        bool accept=false; std::size_t callbacks=0;
        const auto predicate=[&](const ProjectSymbol&) { ++callbacks; return accept; };
        SymbolQuery all; require(query.symbols(all,{},predicate).total==0,"Caller predicate result changed");
        accept=true; require(query.symbols(all,{},predicate).total==model.symbols.size() && callbacks==2*model.symbols.size(),"Mutable caller predicate was cached");

        for (const auto population : {64u,4096u,65536u}) {
            Project large; large.id="paging"; large.name="Paging scale"; large.image=model.image;
            for (unsigned i=0;i<population;++i) large.symbols.push_back({"scale-"+std::to_string(i),"Same",{},{},{}});
            ProjectQueries prepared(large); SymbolQuery filter; filter.name="sAmE";
            const auto initial=prepared.work_stats();
            require(prepared.symbols(filter,{0,7}).total==population,"Scale fixture lost rows");
            const auto first=prepared.work_stats();
            filter.name="SAME";
            for (const auto offset : {7u,14u,21u}) require(prepared.symbols(filter,{offset,7}).entries.size()==7,"Scale page changed");
            const auto after=prepared.work_stats();
            bounded=bounded && first.candidate_rows-initial.candidate_rows==population
                && first.prepared_queries==initial.prepared_queries+1 && after.candidate_rows==first.candidate_rows;
            require(prepared.symbols({}, {0,7}).total==population,"Unfiltered page lost rows");
            bounded=bounded && prepared.work_stats().candidate_rows==after.candidate_rows;
            std::cout << "{\"scale\":" << population << ",\"first_visits\":" << first.candidate_rows-initial.candidate_rows
                      << ",\"later_visits\":" << after.candidate_rows-first.candidate_rows << "}\n";
        }
        ProjectQueries concurrent(model); std::atomic<bool> failed=false;
        std::vector<std::thread> workers;
        for (unsigned thread=0;thread<8;++thread) workers.emplace_back([&,thread] {
            try {
                for (unsigned i=0;i<32;++i) {
                    SymbolQuery filter; filter.name=(i+thread)%2 ? "same" : "other";
                    const auto page=concurrent.symbols(filter,{0,1});
                    require(page.total==(filter.name=="same" ? 2u:1u) && page.entries.size()==1,"Concurrent cache replacement mixed results");
                    require(page.entries.front().id==(filter.name=="same" ? "s-array":"s-other"),"Concurrent page read replaced storage");
                }
            } catch (...) { failed=true; }
        });
        for (auto& worker:workers) worker.join(); require(!failed,"Concurrent prepared queries failed");
        std::cout << "All independent semantic, key, refusal, predicate and concurrency checks passed\n";
        require(bounded,"Repeated or case-equivalent pages rescanned catalog rows");
        std::cout << "Prepared catalog work bounds passed\n"; return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
