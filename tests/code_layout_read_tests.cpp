#include "code_layout.hpp"
#include "code_metadata.hpp"
#include "code_layout_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <random>
#include <chrono>
#include <filesystem>
#include <future>
#include <iostream>
#include <stop_token>
#include <tuple>
#include "test_case.hpp"
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
#error Run native layout allocation injection only in Release.
#endif
#endif
namespace {
using namespace diffzilla;
using namespace diffzilla::detail;
using ::diffzilla::test::require;
bool same(const std::vector<Diagnostic>& a, const std::vector<Diagnostic>& b) {
    if (a.size()!=b.size()) return false;
    for (std::size_t i=0;i<a.size();++i) {
        const auto& x=a[i];const auto& y=b[i];
        if (std::tie(x.severity,x.code,x.entity_id,x.module_id,x.message)!=
            std::tie(y.severity,y.code,y.entity_id,y.module_id,y.message)) return false;
    }
    return true;
}
template<class F> void rejects(F action) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    bool refused=false;try {action();} catch(const ValidationError&) {refused=true;}
    require(refused,"Expected invalid layout input refusal");
}
struct Directory {
    std::filesystem::path path=std::filesystem::temp_directory_path()/
        ("diffzilla-layout-read-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() {require(std::filesystem::create_directory(path),"Fixture collision");}
    ~Directory() {std::error_code ignored;std::filesystem::remove_all(path,ignored);}
};
void semantics_and_lifetime(const std::filesystem::path& root) {
    const auto image=parse_pe(testing::layout_bytes(80,false));
    std::unique_ptr<CodeLayoutContext> retained;ProjectReadView model;std::vector<Diagnostic> expected;
    {
        save_project_new(testing::layout_project(image,80,false),root);
        const auto snapshot=load_project_snapshot(root);model=ProjectReadView::seal(ProjectRevision{snapshot});
        CodeLayoutContext native(model,image),legacy(snapshot.project(),image),unused(model,image);
        require(unused.diagnostics("missing").empty() && unused.work().record_positions_prepared==0,
                "Unknown module prepared unused native row positions");
        for (const auto module:{"module","second","missing"}) for (const auto checks:{CodeLayoutChecks::All,CodeLayoutChecks::AllocationBoundaries})
            require(same(native.diagnostics(module,nullptr,{},checks),legacy.diagnostics(module,nullptr,{},checks)),"Native layout diagnostics/caps differ");
        std::vector<StableId> owners{"code-79","code-1","code-79","missing","code-81"};
        const auto selected=native.diagnostics("module",nullptr,owners);
        require(same(selected,legacy.diagnostics("module",nullptr,owners)) && selected.size()==2
            && selected[0].entity_id=="code-1" && selected[1].entity_id=="code-79","Native owner selection changed order/deduplication/scope");
        expected=legacy.diagnostics("module");require(expected.size()==64,"Fixture lost its independent diagnostic cap");
        require(same(code_layout_diagnostics(model,image,"module"),expected),"Native free layout function differs");
        require(native.work().record_positions_prepared==model.contributions().size()
            && native.work().record_position_bytes<=model.contributions().size()*sizeof(void*)*2,
            "Native layout row storage exceeds its linear budget");
        require(legacy.work().record_positions_prepared==0 && legacy.work().record_position_bytes==0,
                "Legacy contiguous layout allocated native row pointers");
        auto positions=std::make_shared<const PositionedRecords<Contribution>>(model.contributions());
        CodeMetadataIndex shared(model,nullptr,CodeMetadataFunctions::Include,positions);
        require(&shared.contributions()==positions.get(),"Layout metadata copied its shared row positions");
        const auto foreign=ProjectReadView::seal(ProjectRevision{snapshot});
        bool invalid_progress=false;NativeTaskControl invalid_control;
        invalid_control.progress=[&](const NativeTaskProgress&) {invalid_progress=true;};
        rejects([&] {CodeMetadataIndex wrong(foreign,&invalid_control,CodeMetadataFunctions::Include,positions);});
        require(!invalid_progress,"Foreign row positions reached caller progress before refusal");
        CodeLayoutContext reentrant(model,image);bool entered=false;
        NativeTaskControl control;control.progress=[&](const NativeTaskProgress&) {
            if (!entered) {entered=true;rejects([&] {(void)reentrant.diagnostics("module");});}
        };
        require(same(reentrant.diagnostics("module",&control),expected) && entered,"Reentrant refusal damaged the outer layout request");
        CodeLayoutContext pinned(model,image);std::string module="module";bool mutated=false;
        owners={"code-1","code-79"};
        control.progress=[&](const NativeTaskProgress&) {if (!mutated) {mutated=true;owners.clear();owners.shrink_to_fit();module="second";}};
        require(same(pinned.diagnostics(module,&control,owners),selected) && mutated,"Callback changed pinned native selectors");
        CodeLayoutContext retry(model,image);std::stop_source stop;control.stop_token=stop.get_token();bool cancelled=false;
        control.progress=[&](const NativeTaskProgress& progress) {if (progress.phase=="analysis-owner-index" && progress.completed==256) stop.request_stop();};
        try {(void)retry.diagnostics("module",&control);} catch(const TaskCancelled&) {cancelled=true;}
        require(cancelled && retry.work().record_positions_prepared==0,"Cancelled owner preparation published partial row storage");
        require(same(retry.diagnostics("module"),expected),"Native owner-index retry changed diagnostics");
        const auto wrong_image=parse_pe(testing::layout_bytes(3,true));
        rejects([&] {CodeLayoutContext wrong(model,wrong_image);(void)wrong.diagnostics("module");});
        retained=std::make_unique<CodeLayoutContext>(model,image);
        ProjectEditor editor(snapshot);require(editor.apply("Layout source lifetime",[](Project& p) {p.symbols[0].name="Changed";}),"Lifetime fixture edit did not change");
        require(editor.undo() && editor.redo(),"Lifetime fixture history failed");editor.reset(snapshot);
    }
    std::filesystem::remove_all(root);
    require(same(retained->diagnostics("module"),expected),"Layout lost its source after snapshot/editor/files expired");
    std::vector<std::future<std::vector<Diagnostic>>> readers;
    for (unsigned i=0;i<4;++i) readers.push_back(std::async(std::launch::async,[&] {CodeLayoutContext context(model,image);return context.diagnostics("module");}));
    for (auto& reader:readers) require(same(reader.get(),expected),"Independent concurrent native layout contexts differ");
    require(model.work_stats().legacy_materializations==0,"Native layout materialized a Project");
    model={};require(same(retained->diagnostics("module"),expected),"Sole layout model owner expired");
    rejects([&] {CodeLayoutContext invalid(ProjectReadView{},image);});
    std::cout<<"Native layout complete diagnostics, selector/cancellation/retry, pointer identity, image, lifetime and concurrency gates passed\n";
}
void unrelated_work(const std::filesystem::path& root) {
    require(std::filesystem::create_directory(root),"Work fixture parent collision");
    const auto image=parse_pe(testing::layout_bytes(1,true));
    for (unsigned population:{64u,4096u}) {
        auto project=testing::layout_project(image,1,true);
        for (unsigned i=0;i<population;++i) project.types.push_back({std::string(80,'t')+std::to_string(i),"Unused",4,4,"types/unused.toml"});
        const auto folder=root/std::to_string(population);save_project_new(project,folder);
        const auto snapshot=load_project_snapshot(folder);const auto model=ProjectReadView::seal(ProjectRevision{snapshot});
        std::vector<Diagnostic> actual,expected;
        benchmark::begin_allocations();{CodeLayoutContext context(model,image);actual=context.diagnostics("module");}const auto native=benchmark::end_allocations();
        benchmark::begin_allocations();{const auto copy=model.materialize();CodeLayoutContext context(copy,image);expected=context.diagnostics("module");}const auto control=benchmark::end_allocations();
        require(same(actual,expected) && actual.size()==1,"Materialization control changed exact layout facts");
        require(native.requested_bytes<=131072 && native.calls<=2048,"Native layout prepared unrelated types");
        if (population==4096) require(control.requested_bytes>131072,"Materialization control did not exceed the work bound");
        require(model.work_stats().legacy_materializations==1,"Layout materialization control count differs");
        std::cout<<"{\"layout_unrelated_types\":"<<population<<",\"native_bytes\":"<<native.requested_bytes<<",\"native_calls\":"<<native.calls
            <<",\"control_bytes\":"<<control.requested_bytes<<",\"control_calls\":"<<control.calls<<"}\n";
    }
}
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
void allocation_refusals(const std::filesystem::path& root) {
    const auto image=parse_pe(testing::layout_bytes(3,true));save_project_new(testing::layout_project(image,3,true),root);
    const auto snapshot=load_project_snapshot(root);const auto model=ProjectReadView::seal(ProjectRevision{snapshot});
    CodeLayoutContext legacy(snapshot.project(),image);const auto expected=legacy.diagnostics("module");
    benchmark::begin_allocations();auto measured=std::make_unique<CodeLayoutContext>(model,image);const auto result=measured->diagnostics("module");const auto work=benchmark::end_allocations();
    require(same(result,expected),"Failure baseline layout differs");
    const auto samples=std::min<std::uint64_t>(48,work.calls);require(samples>1,"Layout failure control inactive");
    for (std::uint64_t i=0;i<samples;++i) {
        const auto point=i*(work.calls-1)/(samples-1);std::unique_ptr<CodeLayoutContext> context;bool refused=false;
        benchmark::fail_allocation_after(point);
        try {context=std::make_unique<CodeLayoutContext>(model,image);(void)context->diagnostics("module");}
        catch(const std::bad_alloc&) {refused=true;}
        catch(...) {benchmark::end_allocation_failure();throw;}
        const auto injected=benchmark::end_allocation_failure();require(injected && refused,"Mandatory layout allocation failure did not refuse");
        if (!context) context=std::make_unique<CodeLayoutContext>(model,image);
        require(same(context->diagnostics("module"),expected),"Allocation refusal left partial layout caches");
        require(same(measured->diagnostics("module"),expected),"Allocation refusal damaged an existing layout reader");
    }
    require(model.work_stats().legacy_materializations==0,"Layout failure/retry materialized a Project");
    require(load_project_snapshot(root).project().digest==snapshot.project().digest,"Layout read changed saved metadata");
    std::cout<<"Native layout mandatory allocation refusals/retries: "<<samples<<" positions\n";
}
#endif
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"semantics_and_lifetime", [] { ::diffzilla::test::TempDir d; semantics_and_lifetime(d.path()/"source"); }},
        {"unrelated_work", [] { ::diffzilla::test::TempDir d; unrelated_work(d.path()/"work"); }},
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
        {"allocation_refusals", [] { ::diffzilla::test::TempDir d; allocation_refusals(d.path()/"faults"); }},
#endif
    });
}
