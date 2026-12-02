#include "project_read_fixture.hpp"
#include "query_fixture.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/changes.hpp"
#include "query_records.hpp"
#include "allocation_counter.hpp"
#include "project_read_access.hpp"
#include "synthetic_pe.hpp"
#include <atomic>
#include <random>
#include <chrono>
#include <iostream>
#include <thread>
#include <tuple>

namespace {
using namespace diffzilla;
void require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
template<class F> void rejects(F&& action) {
    try { action(); } catch(const ValidationError&) { return; }
    throw std::runtime_error("Expected invalid read capability refusal");
}
struct Directory {
    std::filesystem::path path=std::filesystem::temp_directory_path()/
        ("diffzilla-read-view-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() { require(std::filesystem::create_directory(path),"Fixture directory collision"); }
    ~Directory() { std::error_code ignored;std::filesystem::remove_all(path,ignored); }
};
using testing::payload;
using testing::check_model;
using testing::folded_fixture;
void ownership_and_roundtrip(const std::filesystem::path& root) {
    save_project_new(folded_fixture(),root);
    ProjectReadView native,retained;Project oracle;
    std::unique_ptr<ProjectQueries> queries;
    rejects([] { ProjectQueries invalid(ProjectReadView{}); });
    {
        auto snapshot=load_project_snapshot(root);oracle=snapshot.project();
        native=ProjectReadView::seal(ProjectRevision{snapshot});retained=ProjectReadView::retain(ProjectRevision{snapshot});
        check_model(native,snapshot.project(),true);check_model(retained,snapshot.project(),false);
        queries=std::make_unique<ProjectQueries>(native);
        require(native.contiguous_project()==nullptr && native.contiguous_revision()==nullptr,"Sealed view retains a whole legacy project");
        auto materialized=native.materialize();
        require(prepare_project_changes(snapshot,materialized,"Read roundtrip").empty(),"Read roundtrip changed saved files");
        require(prepare_project_changes(snapshot,materialized,"Read roundtrip").after_digest()==snapshot.project().digest,"Read roundtrip changed digest");
        materialized.symbols[0].name="Changed independently";
        materialized.extra_tables[0].rows[0][0]="Changed nested row";
        require(native.symbols()[0].name==oracle.symbols[0].name &&
            native.extra_tables()[0].rows[0][0]==oracle.extra_tables[0].rows[0][0],"Materialization aliases mutable rows");
        ProjectEditor editor(snapshot);
        require(editor.apply("Independent edit",[](Project& p) { p.symbols[0].name="Edited separately"; }),"Fixture edit did not apply");
        require(editor.undo() && editor.redo(),"Fixture history failed");editor.reset(snapshot);
        require(native.symbols()[0].name==oracle.symbols[0].name,"Editor changed retained native rows");
    }
    std::filesystem::remove_all(root);
    check_model(native,oracle,true);
    require(retained.symbols()[0].name==oracle.symbols[0].name,"Contiguous lease expired with snapshot");
    auto rows=native.symbols();auto docs=native.extra_tables();auto moved=std::move(native);
    require(!native.valid() && native.symbols().empty() && !native.contiguous_revision(),"Moved model retained a stale descriptor");
    rejects([&] { (void)native.id(); });rejects([&] { (void)native.materialize(); });
    native=std::move(moved);require(!moved.valid(),"Move assignment retained stale descriptor");
    ProjectReadView empty;native.swap(empty);native={};empty={};retained={};
    require(rows.find_id(oracle.symbols[0].id)->name==oracle.symbols[0].name &&
        docs.find_key(oracle.extra_tables[0].path)->rows==oracle.extra_tables[0].rows,"Rows failed to retain independent table owners");
    auto moved_rows=std::move(rows);
    require(rows.empty() && rows.begin()==rows.end(),"Moved rows retain stale descriptors");
    require(moved_rows.size()==oracle.symbols.size(),"Moved rows lost storage");
    moved_rows={};docs={};
    require(queries->modules().total==3 && queries->types().total==2 && queries->symbols().total==5,
        "Native query failed to retain independent table owners");

    std::cout<<"All 13 row families, exact roundtrip, nested aliases, history and independent owner lifetime passed\n";
}
template<class Page> std::vector<std::string> ids(const Page& page) {
    std::vector<std::string> result;for(const auto& row:page.entries) {
        if constexpr(requires { row.id; }) result.push_back(row.id);else result.push_back(row.reference.id);
    }return result;
}
void catalog_reads(const std::filesystem::path& root) {
    save_project_new(testing::query_fixture(),root);auto snapshot=load_project_snapshot(root);
    auto native=ProjectReadView::seal(ProjectRevision{snapshot});ProjectQueries query(native),old(snapshot.project());
    auto image=parse_pe(testing::SyntheticPe{}.build());
    bool mismatch=false;try { ProjectQueries bad(native,&image); } catch(const QueryError& e) { mismatch=e.code()==QueryErrorCode::ImageMismatch; }
    require(mismatch,"Native read query accepted the wrong image identity");
    require(ids(query.symbols())==std::vector<std::string>{"s-other","s-array","s-end","s-next","s-unknown"},"Native symbol catalog changed expected address order");
    require(ids(query.modules())==ids(old.modules()) && ids(query.sections())==ids(old.sections()) &&
        ids(query.contributions())==ids(old.contributions()) && ids(query.types())==ids(old.types()),"Native catalog order changed");
    SymbolQuery symbols;symbols.module_id="module-a";symbols.order=CatalogOrder::Id;
    require(ids(query.symbols(symbols,{1,1}))==std::vector<std::string>{"s-end"},"Native scope/filter/page changed");
    require(query.symbols(symbols).total==3,"Native module filter total changed");
    TypeQuery type;type.id="type-a";require(query.types(type).entries[0].size==0x40u,"Native ID filter changed type payload");
    require(query.diagnostics().total==3,"Native diagnostics changed");
    for(auto kind:{MetadataKind::Source,MetadataKind::Alias,MetadataKind::Evidence,MetadataKind::Range}) {
        MetadataQuery q;q.kind=kind;auto a=query.metadata(q),b=old.metadata(q);
        require(ids(a)==ids(b) && a.total==b.total,"Native metadata order changed");
        for(std::size_t i=0;i<a.entries.size();++i) require(a.entries[i].fields==b.entries[i].fields &&
            a.entries[i].path==b.entries[i].path && a.entries[i].row==b.entries[i].row,"Native metadata fields/locations changed");
    }
    require(native.work_stats().legacy_materializations==0 && query.work_stats().identity_rows==0,"Native catalogs copied a project or rebuilt ID indexes");
    auto references=query.references();require(ids(references)==ids(old.references()) && references.total==6,"Reference compatibility results changed");
    require(native.work_stats().legacy_materializations==0,"Native references materialized a legacy project");
    (void)query.references();require(native.work_stats().legacy_materializations==0,"Warm native references materialized a legacy project");
    ProjectQueries cold(native);
    std::atomic<bool> valid=true;{
        std::vector<std::jthread> workers;
        for(unsigned i=0;i<4;++i) workers.emplace_back([&] {
            try { for(unsigned j=0;j<30;++j) if(cold.types().total!=2 || cold.modules().total!=3 || native.symbols().find_id("s-array")->name!="Same") valid=false; }
            catch(...) { valid=false; }
        });
    }
    require(valid,"Concurrent reads changed immutable facts");
    std::cout<<"Native catalog IDs, scopes, pages, metadata, concurrent reads and zero-materialization references passed\n";
}
// Owning wrapper deliberately hides the native index, preserving the same rows.
struct Unindexed : std::ranges::view_interface<Unindexed> {
    ProjectRecords<OpaqueType> rows;
    auto begin() const { return rows.begin(); }auto end() const { return rows.end(); }
    auto size() const { return rows.size(); }
};
void identity_work(const std::filesystem::path& root) {
    for(unsigned population:{64u,4096u}) {
        auto p=testing::query_fixture();
        for(unsigned i=0;i<population;++i) p.types.push_back({std::string(80,'t')+std::to_string(i),"Unrelated",4,4,"types/unrelated.toml"});
        save_project_new(p,root);auto snapshot=load_project_snapshot(root);
        auto model=ProjectReadView::seal(ProjectRevision{snapshot});auto rows=model.types();
        benchmark::begin_allocations();auto index=detail::index_query_records(rows);auto work=benchmark::end_allocations();
        Unindexed unindexed;unindexed.rows=rows;
        benchmark::begin_allocations();auto control=detail::index_query_records(unindexed);auto rebuilt=benchmark::end_allocations();
        for(const auto& row:rows) require(index.find(row.id)->second==&row && control.find(row.id)->second==&row,"Identity control changed row semantics");
        require(index.uses_retained_index() && !control.uses_retained_index() && index.size()==rows.size(),"Index capability selection changed");
        require(!index.contains("absent") && !control.contains("absent"),"Missing identity found");
        require(work.requested_bytes<=4096 && work.calls<=4,"Native identity preparation scales with unrelated rows");
        if(population==4096) require(rebuilt.requested_bytes>4096 && rebuilt.calls>population,"Semantic control failed to expose global hash rebuild");
        const auto* expected=rows.find_id("type-a");control={};unindexed.rows={};rows={};model={};
        require(index.find("type-a")->second==expected,"Native index lost owning row view");
        std::cout<<"{\"types\":"<<population<<",\"identity_bytes\":"<<work.requested_bytes<<",\"identity_calls\":"<<work.calls
            <<",\"control_bytes\":"<<rebuilt.requested_bytes<<",\"control_calls\":"<<rebuilt.calls<<"}\n";
        std::filesystem::remove_all(root);
    }
}
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
void allocation_refusals(const std::filesystem::path& root) {
    save_project_new(folded_fixture(),root);const auto snapshot=load_project_snapshot(root);
    const auto oracle=snapshot.project();const ProjectRevision revision{snapshot};
    const auto model=ProjectReadView::seal(revision);
    auto exercise=[&](const char* name,auto action,auto verify) {
        benchmark::begin_allocations();{ auto complete=action();(void)complete; }
        const auto baseline=benchmark::end_allocations();
        require(baseline.calls>0,"Allocation refusal fixture made no allocation requests");
        const auto samples=std::min<std::uint64_t>(48,baseline.calls);
        for(std::uint64_t i=0;i<samples;++i) {
            const auto fail_at=samples==1?0:i*(baseline.calls-1)/(samples-1);
            benchmark::fail_allocation_after(fail_at);bool refused=false;
            std::optional<decltype(action())> completed;
            try { completed.emplace(action()); }
            catch(const std::bad_alloc&) { refused=true; }
            catch(...) { benchmark::end_allocation_failure();throw; }
            const bool injected=benchmark::end_allocation_failure();
            if(!refused || !injected) std::cout<<"Allocation diagnosis "<<name<<" sample="<<i<<" fail_at="<<fail_at
                <<" baseline="<<baseline.calls<<" refused="<<refused<<" injected="<<injected<<'\n';
            if(injected && !refused) verify(*completed);
            require(refused && injected,"Mandatory read-boundary allocation did not refuse");
            // Build from the original source again, then compare all fields to
            // the independent oracle. Both the source and old readers survive.
            check_model(ProjectReadView::seal(revision),oracle,true);
            check_model(model,oracle,true);
            verify(action());
        }
        std::cout<<"Read allocation refusals and exact retries: "<<name<<' '<<samples<<'/'<<samples
            <<" ("<<baseline.calls<<" baseline requests)\n";
    };
    exercise("retain",[&] { return ProjectReadView::retain(revision); },[&](const ProjectReadView& read) {
        require(read.contiguous_project()==&snapshot.project(),"Retain retry copied storage");
        check_model(read,snapshot.project(),false);
    });
    exercise("seal",[&] { return ProjectReadView::seal(revision); },[&](const ProjectReadView& read) { check_model(read,oracle,true); });
    exercise("materialize",[&] { return model.materialize(); },[&](const Project& result) {
        require(prepare_project_changes(snapshot,result,"Allocation retry").empty(),"Materialization retry changed saved bytes");
        require(result.references.size()==oracle.references.size(),"Retry lost reference locations");
        for(std::size_t i=0;i<result.references.size();++i)
            require(payload(result.references[i])==payload(oracle.references[i]),"Retry changed a saved reference location");
    });
    const auto attempts=model.work_stats().legacy_materializations;
    const auto targets=Listing(model).search("",ListingTargetKind::All,100);
    exercise("listing",[&] { return std::make_unique<Listing>(model); },[&](const std::unique_ptr<Listing>& listing) {
        const auto actual=listing->search("",ListingTargetKind::All,100);
        require(actual.size()==targets.size(),"Listing retry changed target count");
        for(std::size_t i=0;i<actual.size();++i) {
            if(actual[i].name!=targets[i].name) std::cout<<"Target text changed under allocation failure: expected ["<<targets[i].name
                <<"] actual ["<<actual[i].name<<"]\n";
            require(std::tie(actual[i].id,actual[i].name,actual[i].rva,actual[i].kind,actual[i].owner_id)==
                std::tie(targets[i].id,targets[i].name,targets[i].rva,targets[i].kind,targets[i].owner_id),"Listing allocation failure silently changed target fields");
        }
        for(const auto& row:oracle.references) {
            const auto value=listing->reference(row.id);
            require(value && payload(value->reference)==payload(row),"Listing retry changed a saved reference");
        }
    });
    require(model.work_stats().legacy_materializations==attempts,"Listing allocation failures materialized a Project");
    Listing reset_reader(model);
    benchmark::begin_allocations();reset_reader.reset(model);const auto reset_work=benchmark::end_allocations();
    const auto reset_samples=std::min<std::uint64_t>(48,reset_work.calls);
    require(reset_samples>1,"Reset allocation control is inactive");
    for(std::uint64_t i=0;i<reset_samples;++i) {
        reset_reader.reset(model);
        benchmark::fail_allocation_after(i*(reset_work.calls-1)/(reset_samples-1));bool refused=false;
        try {reset_reader.reset(model);} catch(const std::bad_alloc&) {refused=true;}
        catch(...) {benchmark::end_allocation_failure();throw;}
        const bool injected=benchmark::end_allocation_failure();
        require(refused && injected,"Mandatory reset allocation did not refuse");
        rejects([&] {(void)reset_reader.page(Rva{0x1000});});
        reset_reader.reset(model);
        for(const auto& row:oracle.references) {
            const auto value=reset_reader.reference(row.id);
            require(value && payload(value->reference)==payload(row),"Reset retry changed a saved reference");
        }
        check_model(model,oracle,true);
    }
    require(model.work_stats().legacy_materializations==attempts,"Reset failures materialized a Project");
    std::cout<<"Read allocation refusals and exact retries: listing-reset "<<reset_samples<<'/'<<reset_samples<<'\n';

}
#endif
// A report checks that it materialized nothing; a copy of the same view materialized on another thread meanwhile
// counts in the shared count but not in the report's own thread.
void thread_counts(const std::filesystem::path& root) {
    save_project_new(folded_fixture(),root);
    const auto view=ProjectReadView::seal(ProjectRevision{load_project_snapshot(root)});
    const auto shared=view.work_stats().legacy_materializations,own=detail::materializations_on_this_thread();
    std::thread([copy=view] { (void)copy.materialize(); }).join();
    require(view.work_stats().legacy_materializations==shared+1,"A copy's materialization is not in the shared count");
    require(detail::materializations_on_this_thread()==own,"Another thread's materialization counted on this one");
    (void)view.materialize();
    require(detail::materializations_on_this_thread()==own+1,"This thread's materialization was not counted");
}
static_assert(std::ranges::forward_range<const ProjectRecords<ProjectSymbol>>);
static_assert(detail::StableRecordRange<ProjectRecords<ProjectSymbol>,ProjectSymbol>);
static_assert(!std::is_constructible_v<ProjectReadView,const Project&>);
}
int main() {
    try {
        Directory directory;ownership_and_roundtrip(directory.path/"roundtrip");
        catalog_reads(directory.path/"catalog");identity_work(directory.path/"identity");
        thread_counts(directory.path/"threads");
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
        throw std::runtime_error("Allocation refusal probe requires Release; Debug injection is unsupported");
#else
        allocation_refusals(directory.path/"faults");
#endif
#endif
        return 0;
    } catch(const std::exception& e) { std::cerr<<e.what()<<'\n';return 1; }
}
