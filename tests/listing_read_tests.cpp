#include "query_fixture.hpp"
#include "discovery_fixture.hpp"
#include "code_analysis.hpp"
#include "allocation_counter.hpp"
#include <atomic>
#include <random>
#include <chrono>
#include <iostream>
#include <thread>
#include <tuple>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using namespace diffzilla::detail;
using ::diffzilla::test::require;
template<class F> void rejects(F action) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {action();} catch(const ValidationError&) {return;}
    throw std::runtime_error("Expected invalid/stale read refusal");
}
struct Directory {
    std::filesystem::path path=std::filesystem::temp_directory_path()/
        ("diffzilla-owned-listing-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() {require(std::filesystem::create_directory(path),"Fixture collision");}
    ~Directory() {std::error_code ignored;std::filesystem::remove_all(path,ignored);}
};
auto reference_facts(const ListingReferenceInfo& r) {
    const auto& v=r.reference;
    return std::tuple{v.id,v.contribution_id,v.source,v.kind,v.target_id,v.addend,v.observed_target,v.state,v.provenance,v.file,v.line,
        r.target_name,r.intended_target,r.target_overflow,r.anchor,r.target_outside_image,r.source_module_id,r.target_contribution_id,
        r.target_module_id,r.source_owner_missing,r.source_field_outside_owner,r.source_ownership_overlap};
}
void compare(const ListingPage& a,const ListingPage& b) {
    require(std::tie(a.requested,a.previous,a.pending,a.at_end,a.decoded_bytes)==std::tie(b.requested,b.previous,b.pending,b.at_end,b.decoded_bytes)
        && a.rows.size()==b.rows.size() && bool(a.continuation)==bool(b.continuation),"Native page envelope changed");
    for(std::size_t i=0;i<a.rows.size();++i) {
        const auto& x=a.rows[i];const auto& y=b.rows[i];
        require(std::tie(x.start,x.end,x.kind,x.backing,x.file_offset,x.bytes,x.text,x.owner_ids,x.reference_ids,x.notes,x.label_count,
            x.owner_count,x.reference_count,x.annotations_truncated,x.relocation_field,x.inline_table,x.tentative)==
            std::tie(y.start,y.end,y.kind,y.backing,y.file_offset,y.bytes,y.text,y.owner_ids,y.reference_ids,y.notes,y.label_count,
            y.owner_count,y.reference_count,y.annotations_truncated,y.relocation_field,y.inline_table,y.tentative),"Native row changed");
        require(x.labels.size()==y.labels.size() && x.instruction_targets.size()==y.instruction_targets.size(),"Native annotation count changed");
        for(std::size_t j=0;j<x.labels.size();++j) require(std::tie(x.labels[j].id,x.labels[j].name,x.labels[j].rva)==
            std::tie(y.labels[j].id,y.labels[j].name,y.labels[j].rva),"Native label changed");
        for(std::size_t j=0;j<x.instruction_targets.size();++j) {
            const auto& u=x.instruction_targets[j];const auto& v=y.instruction_targets[j];
            require(std::tie(u.va,u.rva,u.operand_index,u.field_offset,u.field_size,u.relative)==
                std::tie(v.va,v.rva,v.operand_index,v.field_offset,v.field_size,v.relative),"Native instruction target changed");
        }
    }
}
void compare_pages(Listing& native,Listing& legacy,Rva start) {
    auto a=native.page(start,16),b=legacy.page(start,16);
    for(unsigned turn=0;;++turn) {
        compare(a,b);if(!a.continuation) break;
        require(turn<1000,"Continuation did not finish");
        a=native.resume(*a.continuation,16);b=legacy.resume(*b.continuation,16);
    }
}
void reference_reads(const std::filesystem::path& root) {
    save_project_new(testing::query_fixture(),root);const auto snapshot=load_project_snapshot(root);
    auto model=ProjectReadView::seal(ProjectRevision{snapshot});Listing native(model),legacy(snapshot.project());
    for(const auto& ref:snapshot.project().references) {
        const auto a=native.reference(ref.id),b=legacy.reference(ref.id);
        require(a && b && reference_facts(*a)==reference_facts(*b),"Native reference facts changed");
    }
    require(native.reference("r-array")->intended_target==Rva{0x2040} && native.reference("r-array")->anchor==Rva{0x2000},"Native target/addend identity changed");
    for(auto mode:{ReferenceQueryMode::TargetIdentity,ReferenceQueryMode::TargetContribution,ReferenceQueryMode::SourceOwner,
                  ReferenceQueryMode::TargetAddress,ReferenceQueryMode::TargetRange,ReferenceQueryMode::SourceFieldsTouching}) {
        ReferenceQuery q;q.mode=mode;
        q.id=mode==ReferenceQueryMode::TargetIdentity?"s-array":mode==ReferenceQueryMode::SourceOwner?"source":"array";
        q.begin=Rva{mode==ReferenceQueryMode::SourceFieldsTouching?0x2100u:0x2040u};q.end=q.begin.value+16;
        auto a=native.query_references(q),b=legacy.query_references(q);require(a.total()==b.total(),"Native relation total changed");
        for(std::size_t offset=0;offset<=a.total();++offset) {
            const auto x=native.reference_page(a,offset,2),y=legacy.reference_page(b,offset,2);
            require(x.total==y.total && x.offset==y.offset && x.next_offset==y.next_offset && x.entries.size()==y.entries.size(),"Native relation page changed");
            for(std::size_t i=0;i<x.entries.size();++i) require(reference_facts(x.entries[i])==reference_facts(y.entries[i]),"Native relation payload changed");
        }
    }
    compare_pages(native,legacy,Rva{0x2000});
    const auto expected=snapshot.project().modules.size()+snapshot.project().sections.size()+snapshot.project().contributions.size()
        +snapshot.project().symbols.size()+snapshot.project().references.size();
    require(native.stats().record_positions_prepared==expected && native.stats().record_position_bytes<=expected*sizeof(void*)*2,"Native pointer positions duplicate rows or exceed the linear budget");
    require(legacy.stats().record_positions_prepared==0 && legacy.stats().record_position_bytes==0,"Contiguous listing allocated pointer positions");
    PositionedRecords<Diagnostic> diagnostics(model.diagnostics());
    require(diagnostics.prepared_rows()==3 && &diagnostics[0]==&model.diagnostics()[0],"Unindexed native rows confused with contiguous storage");
    require(model.work_stats().legacy_materializations==0,"Native Listing materialized a Project");
    std::cout<<"Native references, six relation modes/pages, annotations and pointer accounting passed\n";
}
void discovery_lifetime(const std::filesystem::path& root) {
    const auto image=parse_pe(testing::switch_bytes());save_project_new(testing::discovery_project(image,true),root);
    std::unique_ptr<Listing> listing;std::shared_ptr<const CodeMetadataIndex> functions;ProjectReadView model,edited;
    FunctionProposal expected;ListingQueryHandle stale;
    {
        const auto snapshot=load_project_snapshot(root);model=ProjectReadView::seal(ProjectRevision{snapshot});
        Listing legacy(snapshot.project(),&image);listing=std::make_unique<Listing>(model,&image);
        compare_pages(*listing,legacy,Rva{0x1000});expected=legacy.discover_function(Rva{0x1000});
        require(listing->discover_function(Rva{0x1000})==expected && expected.tables.size()==1,"Native guarded-switch discovery changed");
        stale=listing->query_owned_symbols("switch");
        auto ownership=std::make_shared<CodeMetadataIndex>(model,nullptr,CodeMetadataFunctions::Omit);functions=prepare_function_metadata(ownership);
        require(&functions->contributions()==&ownership->contributions(),"Enrichment duplicated row positions");
        auto wrong=ProjectReadView::seal(ProjectRevision{snapshot});
        rejects([&] {CodeAnalysis invalid(wrong,image,Rva{0x1000},WalkPolicy::Function,{}, {},functions);});
        require(functions->belongs_to(model) && !functions->belongs_to(wrong),"Native revision guard changed");
        ProjectEditor editor(snapshot);require(editor.apply("Native read rename",[](Project& p) {p.symbols[0].name="Edited native label";}),"Fixture edit was a no-op");
        edited=ProjectReadView::seal(editor.retain_revision());require(editor.undo() && editor.redo(),"Fixture history failed");editor.reset(snapshot);
    }
    std::filesystem::remove_all(root);
    require(listing->discover_function(Rva{0x1000})==expected && functions->claims(0x1000).owner->id=="switch","Native source lifetime expired");
    const auto calls=listing->stats().decode_calls;listing->reset(edited,&image);rejects([&] {(void)listing->symbol_page(stale);});
    (void)listing->page(Rva{0x1000},16);
    require(listing->stats().decode_calls==calls && listing->search("Edited native label").size()==1,"Native reset lost decode reuse or labels");
    require(model.work_stats().legacy_materializations==0 && edited.work_stats().legacy_materializations==0,"Native analysis/reset materialized a Project");
    std::atomic<bool> valid=true;{
        Listing cold(edited,&image);
        std::vector<std::jthread> threads;for(unsigned i=0;i<4;++i) threads.emplace_back([&] {
            try {if(cold.discover_function(Rva{0x1000})!=expected) valid=false;} catch(...) {valid=false;}
        });
    }require(valid,"Concurrent cold native discovery changed results");
    model={};edited={};functions.reset();require(listing->discover_function(Rva{0x1000})==expected,"Sole Listing owner lost its model");
    rejects([&] {listing->reset(ProjectReadView{},&image);});rejects([&] {(void)listing->page(Rva{0x1000});});
    std::cout<<"Native decode/discovery, revision guard, source/editor/reset lifetimes, stale handles and cache reuse passed\n";
}
void positions_cancel(const std::filesystem::path& root) {
    const auto image=parse_pe(testing::switch_bytes());auto p=testing::discovery_project(image,true);
    for(unsigned i=0;i<4096;++i) p.contributions.push_back({"marker-"+std::to_string(i),"module","text",Rva{0x1100},0,SectionKind::Data});
    save_project_new(p,root);const auto snapshot=load_project_snapshot(root);auto model=ProjectReadView::seal(ProjectRevision{snapshot});
    PositionedRecords<Contribution> rows(model.contributions());require(rows.prepared_rows()==4097,"Native row capture lost chunk boundaries");
    for(std::size_t i=0;i<rows.size();++i) require(&rows[i]==&model.contributions().at(i),"Native row position changed identity");
    auto metadata=std::make_shared<CodeMetadataIndex>(model,nullptr,CodeMetadataFunctions::Omit);
    require(metadata->first_starting_at(0x1000)->id=="switch" && !metadata->first_starting_at(0x1100),"Native marker handling changed");
    FirstOwnerIndex first(metadata);require(first.first_at(0x1000)->id=="switch" && !first.first_at(0x1100),"Native first owner changed");
    std::stop_source stop;NativeTaskControl control;control.stop_token=stop.get_token();bool reached=false,cancelled=false;
    control.progress=[&](const NativeTaskProgress& progress) {if(progress.phase=="analysis-contribution-index" && progress.completed==256) {reached=true;stop.request_stop();}};
    try {CodeMetadataIndex interrupted(model,&control);} catch(const TaskCancelled&) {cancelled=true;}
    require(reached && cancelled && metadata->claims(0x1000).owner->id=="switch","Cancellation damaged retained native metadata");
    cancelled=false;try {PositionedRecords<Contribution> interrupted(model.contributions(),&control);} catch(const TaskCancelled&) {cancelled=true;}
    require(cancelled,"Native row capture ignored a requested stop");
    std::cout<<"Native multi-leaf positions, zero markers, first owners and cancellation passed\n";
}
void unrelated_work(const std::filesystem::path& root) {
    bool bounded=true;
    for(unsigned population:{64u,4096u}) {
        auto p=testing::query_fixture();for(unsigned i=0;i<population;++i) p.types.push_back({std::string(80,'t')+std::to_string(i),"Unused",4,4,"types/unused.toml"});
        save_project_new(p,root);const auto snapshot=load_project_snapshot(root);auto model=ProjectReadView::seal(ProjectRevision{snapshot});
        std::vector<ListingReferenceInfo> actual,control;
        benchmark::begin_allocations();{ProjectQueries query(model);actual=query.references().entries;}const auto native=benchmark::end_allocations();
        benchmark::begin_allocations();{const auto copy=model.materialize();ProjectQueries query(copy);control=query.references().entries;}const auto copied=benchmark::end_allocations();
        require(actual.size()==6 && actual.size()==control.size(),"Materialization control changed total");
        for(std::size_t i=0;i<actual.size();++i) require(reference_facts(actual[i])==reference_facts(control[i]),"Materialization control changed facts");
        require(model.work_stats().legacy_materializations==1,"Materialization control counter changed");
        bounded=bounded && native.requested_bytes<=65536 && native.calls<=512;
        if(population==4096) require(copied.requested_bytes>65536,"Qualified materialization control did not exceed work gate");
        std::cout<<"{\"unrelated_types\":"<<population<<",\"native_bytes\":"<<native.requested_bytes<<",\"native_calls\":"<<native.calls
            <<",\"copy_bytes\":"<<copied.requested_bytes<<",\"copy_calls\":"<<copied.calls<<"}\n";
        std::filesystem::remove_all(root);
    }
    require(bounded,"Native references prepare unrelated types");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"reference_reads", [] { ::diffzilla::test::TempDir d; reference_reads(d.path()/"references"); }},
        {"discovery_lifetime", [] { ::diffzilla::test::TempDir d; discovery_lifetime(d.path()/"discovery"); }},
        {"positions_cancel", [] { ::diffzilla::test::TempDir d; positions_cancel(d.path()/"positions"); }},
        {"unrelated_work", [] { ::diffzilla::test::TempDir d; unrelated_work(d.path()/"work"); }},
    });
}
