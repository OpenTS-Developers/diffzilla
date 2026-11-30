#include "project_read_fixture.hpp"
#include "native_project_input.hpp"
#include "indexed_record_table.hpp"
#include "project_transaction.hpp"
#include "allocation_counter.hpp"
#include "diffzilla/changes.hpp"
#include <algorithm>
#include <random>
#include <array>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <stop_token>
#include "test_case.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
#ifdef _DEBUG
#error Run consuming-loader allocation injection only in Release.
#endif
#endif
namespace {
using namespace diffzilla;
using namespace diffzilla::detail;
namespace fs=std::filesystem;
using ::diffzilla::test::require;
struct Directory {
    fs::path path=fs::temp_directory_path()/("diffzilla-owned-load-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() {require(fs::create_directory(path),"Fixture collision");}
    ~Directory() {std::error_code ignored;fs::remove_all(path,ignored);}
};
std::string read(const fs::path& path) {
    std::ifstream input(path,std::ios::binary);require(bool(input),"Cannot read test file");
    return {std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};
}
void write(const fs::path& path,const std::string& bytes) {
    std::ofstream output(path,std::ios::binary|std::ios::trunc);output.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));output.close();
    require(bool(output),"Cannot write test file");
}
std::size_t copies=0,moves=0,live=0;
struct Row {
    std::string id,name;std::vector<std::vector<std::string>> nested;
    Row() {++live;}
    Row(const Row& r):id(r.id),name(r.name),nested(r.nested) {++live;++copies;}
    Row(Row&& r) noexcept:id(std::move(r.id)),name(std::move(r.name)),nested(std::move(r.nested)) {++live;++moves;}
    Row& operator=(const Row&)=default;Row& operator=(Row&&) noexcept=default;
    ~Row() {--live;}
};
std::vector<Row> rows(std::size_t count) {
    std::vector<Row> result;result.reserve(count);
    for (std::size_t i=0;i<count;++i) {Row r;r.id=(i%2?"r-":std::string(80,'i'))+std::to_string(i);
        r.name=std::string(256,'n')+std::to_string(i);r.nested={{"key",std::string(256,'p')+std::to_string(i)}};result.push_back(std::move(r));}
    return result;
}
void check(const IndexedRecordTable<Row>& table,std::size_t count) {
    ::diffzilla::test::need(true, "Local check helper reached");
    require(table.size()==count,"Consumed rows lost count");std::size_t i=0;
    for (const auto& row:table.records()) {
        const auto id=(i%2?"r-":std::string(80,'i'))+std::to_string(i);
        require(row.id==id && row.name==std::string(256,'n')+std::to_string(i)
            && row.nested==std::vector<std::vector<std::string>>{{"key",std::string(256,'p')+std::to_string(i)}},"Consumed payload/order changed");
        require(table.find(id)==&row && table.position(id)==i,"Consumed locator/parent index is wrong");++i;
    }
}
struct Cancelled {};
std::size_t sort_comparisons=0;
struct SortKey {
    unsigned value;
    bool operator<(const SortKey& other) const noexcept {++sort_comparisons;return value<other.value;}
};
void consuming_storage() {
    for (std::size_t count:{0u,1u,127u,128u,129u,4096u,65536u}) {
        auto values=rows(count);copies=moves=0;
        benchmark::begin_allocations();const auto copying=IndexedRecordTable<Row>::seal(values);const auto old=benchmark::end_allocations();
        require(copies==count,"Copying control did not copy every input row");check(copying,count);
        copies=moves=0;benchmark::begin_allocations();
        const auto owned=IndexedRecordTable<Row>::from_owned_records(RecordTableAccess::consume(std::move(values),[] {}),RecordIdentity{},[] {});
        const auto current=benchmark::end_allocations();require(copies==0 && moves==count,"Private consuming builder copied rows or moved them repeatedly");check(owned,count);
        if (count==4096) require(current.requested_bytes<old.requested_bytes,"Consuming constructor did not reduce qualified allocation traffic");
        std::cout<<"{\"consume_rows\":"<<count<<",\"copy_bytes\":"<<old.requested_bytes<<",\"consume_bytes\":"<<current.requested_bytes<<",\"data_copies\":"<<copies<<",\"data_moves\":"<<moves<<"}\n";
    }
    require(live==0,"Consumed table lifetime leaked rows");
    using Index=RecordIndex<SortKey,unsigned>;
    std::vector<Index::Entry> entries;entries.reserve(4096);
    for(unsigned i=0;i<4096;++i)entries.push_back({SortKey{4096-i},i});
    sort_comparisons=0;bool sorting_cancelled=false;
    try {(void)Index::consume(std::move(entries),[] {if(sort_comparisons>=128)throw Cancelled{};});}
    catch(const Cancelled&) {sorting_cancelled=true;}
    require(sorting_cancelled && sort_comparisons>=128,"Index sorting did not checkpoint during comparison work");
    for (unsigned point:{1u,8u,64u,128u,256u}) {
        bool cancelled=false;unsigned checkpoints=0;
        try {auto values=rows(4096);auto stop=[&] {if(++checkpoints==point) throw Cancelled{};};
            const auto table=IndexedRecordTable<Row>::from_owned_records(RecordTableAccess::consume(std::move(values),stop),RecordIdentity{},stop);(void)table;
        } catch(const Cancelled&) {cancelled=true;}
        require(cancelled && live==0,"Cancelled consumption/index construction leaked or ignored its checkpoint");
    }
}
void owned_load(const fs::path& root) {
    save_project_new(testing::folded_fixture(),root);Project oracle;ProjectReadView model;
    {
        const auto snapshot=load_project_snapshot(root);oracle=snapshot.project();
        fs::path input=root;bool changed=false;NativeTaskControl control;
        control.progress=[&](const NativeTaskProgress& p) {if(p.phase=="native-model-build" && p.completed==0) {changed=true;input=root/"wrong";}};
        model=load_project_read_view(input,&control);require(changed,"Private producer progress inactive");
        testing::check_model(model,oracle,true);
        require(!model.contiguous_project() && !model.contiguous_revision() && model.work_stats().legacy_materializations==0,"Owned loader retained/materialized a legacy model");
        const auto mutable_copy=model.materialize();require(prepare_project_changes(snapshot,mutable_copy,"Native load roundtrip").empty(),"Native load changed exact saved files");
        auto altered=mutable_copy;altered.symbols[0].name="Independent";altered.extra_tables[0].rows[0][0]="Independent";
        testing::check_model(model,oracle,true);
        for (unsigned family:{0u,4u,13u}) {
            std::stop_source stop;NativeTaskControl cancelled;cancelled.stop_token=stop.get_token();
            cancelled.progress=[&](const NativeTaskProgress& p) {if(p.phase=="native-model-build" && p.completed==family)stop.request_stop();};
            bool refused=false;try {(void)load_project_read_view(root,&cancelled);} catch(const TaskCancelled&) {refused=true;}
            require(refused,"Owned producer ignored construction cancellation");testing::check_model(load_project_read_view(root),oracle,true);
        }
    }
    fs::remove_all(root);testing::check_model(model,oracle,true);
    const auto id=oracle.symbols[0].id;auto symbols=model.symbols();auto documents=model.extra_tables();model={};
    require(symbols.find_id(id)->name==oracle.symbols[0].name && documents.find_key(oracle.extra_tables[0].path)->rows==oracle.extra_tables[0].rows,"Owned input expired with the loader/source");
}
void qualified_conversion_work(const fs::path& root) {
    require(fs::create_directory(root),"Work fixture collision");
    for (unsigned count:{64u,4096u}) {
        auto p=testing::folded_fixture();for (unsigned i=0;i<count;++i)p.types.push_back({std::string(80,'t')+std::to_string(i),std::string(128,'n'),4,4,"types/unused.toml"});
        const auto folder=root/std::to_string(count);save_project_new(p,folder);const auto snapshot=load_project_snapshot(folder);
        benchmark::AllocationCounts consumed;NativeTaskControl control;
        control.progress=[&](const NativeTaskProgress& p) {if(p.phase=="native-model-build") {if(p.completed==0)benchmark::begin_allocations();else if(p.completed==13)consumed=benchmark::end_allocations();}};
        const auto model=load_project_read_view(folder,&control);testing::check_model(model,snapshot.project(),true);
        benchmark::begin_allocations();const auto copied=ProjectReadView::seal(ProjectRevision{snapshot});const auto copying=benchmark::end_allocations();testing::check_model(copied,snapshot.project(),true);
        require(consumed.requested_bytes<copying.requested_bytes && consumed.calls<copying.calls,"Private conversion did not reduce copying-control traffic");
        std::cout<<"{\"owned_load_types\":"<<count<<",\"conversion_bytes\":"<<consumed.requested_bytes<<",\"conversion_calls\":"<<consumed.calls
            <<",\"copy_bytes\":"<<copying.requested_bytes<<",\"copy_calls\":"<<copying.calls<<"}\n";
    }
}
ProjectFiles metadata(const fs::path& root,const ProjectFiles& names) {ProjectFiles result;for(const auto& [path,bytes]:names) {(void)bytes;result.emplace(path,read(root/path));}return result;}
int prepared_child(const fs::path& root) {
    const auto snapshot=load_project_snapshot(root);const auto before=snapshot.project().files.materialize();auto after=before;after["project.toml"]+="\n# owned loader recovery\n";
    const std::array<FileChange,1> changes{{{"project.toml",before.at("project.toml"),after.at("project.toml")}}};
    ProjectTransaction transaction(root,[&] {return metadata(root,before);},[](const ProjectFiles&) {},
        [](TransactionPoint point,std::size_t) {if(point==TransactionPoint::Prepared)std::_Exit(37);});
    (void)transaction.commit(project_files_digest(before),project_files_digest(after),changes);return 1;
}
void prepare_journal(const fs::path& executable,const fs::path& root) {
#ifdef _WIN32
    auto command=L"\""+executable.native()+L"\" --prepare-recovery \""+root.native()+L"\"";
    STARTUPINFOW start{};start.cb=sizeof(start);PROCESS_INFORMATION child{};
    require(CreateProcessW(nullptr,command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&start,&child)!=FALSE,"Cannot start recovery test child");
    const auto waited=WaitForSingleObject(child.hProcess,30000);if(waited!=WAIT_OBJECT_0){TerminateProcess(child.hProcess,99);WaitForSingleObject(child.hProcess,5000);}
    DWORD code=0;GetExitCodeProcess(child.hProcess,&code);CloseHandle(child.hThread);CloseHandle(child.hProcess);
    require(waited==WAIT_OBJECT_0 && code==37,"Recovery test child did not leave its prepared journal");
#else
    const auto child=fork();require(child>=0,"Cannot fork recovery test child");
    if(!child){execl(executable.c_str(),executable.c_str(),"--prepare-recovery",root.c_str(),static_cast<char*>(nullptr));_exit(127);}
    int status=0;require(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==37,"Recovery test child failed");
#endif
}
void recovery_and_rejections(const fs::path& root,const fs::path& executable) {
    save_project_new(testing::folded_fixture(),root);const auto snapshot=load_project_snapshot(root);const auto before=snapshot.project().files.materialize();auto after=before;after["project.toml"]+="\n# owned loader recovery\n";
    prepare_journal(executable,root);const auto pending=root/".local/diffzilla/pending";const auto journal=read(pending/"manifest.bin");
    std::stop_source early;early.request_stop();NativeTaskControl control;control.stop_token=early.get_token();bool refused=false;
    try {(void)load_project_read_view(root,&control);} catch(const TaskCancelled&) {refused=true;}
    require(refused && read(pending/"manifest.bin")==journal && metadata(root,before)==before,"Pre-admission cancellation altered pending recovery");
    std::stop_source late;control.stop_token=late.get_token();bool observed=false;control.progress=[&](const NativeTaskProgress& p) {
        if(p.phase=="metadata-parse" && p.completed==0) {require(fs::exists(pending) && metadata(root,before)==before,"A read wrote the pending save");observed=true;late.request_stop();}
    };
    refused=false;try {(void)load_project_read_view(root,&control);} catch(const TaskCancelled&) {refused=true;}
    require(refused && observed && read(pending/"manifest.bin")==journal && metadata(root,before)==before,"A cancelled read changed the pending save");
    // A read lays the pending save over the files and writes nothing (C11); the next save finishes it.
    const auto overlaid=load_project_read_view(root);require(overlaid.files().view()==after && overlaid.digest()==project_files_digest(after),"A read did not see the pending save");
    require(read(pending/"manifest.bin")==journal && metadata(root,before)==before,"A read wrote the pending save");
    {ProjectTransaction saving(root,[&] {return metadata(root,before);},[](const ProjectFiles&) {});}
    require(!fs::exists(pending) && metadata(root,before)==after,"Opening a save did not finish the pending save");
    auto broken=read(root/"sections.csv");const auto pos=broken.find("section-b");require(pos!=std::string::npos,"Broken fixture missing section");broken.replace(pos,9,"project");write(root/"sections.csv",broken);
    bool native=false,legacy=false;try {(void)load_project_read_view(root);} catch(const ValidationError&) {native=true;}
    try {(void)load_project_snapshot(root);} catch(const ValidationError&) {legacy=true;}
    require(native && legacy,"Owned loader bypassed global structural validation");
}
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
void failure_positions(const fs::path& root) {
    save_project_new(testing::folded_fixture(),root);const auto snapshot=load_project_snapshot(root);const auto original=snapshot.project().files;
    benchmark::AllocationCounts work;NativeTaskControl measure;
    measure.progress=[&](const NativeTaskProgress& p) {if(p.phase=="native-model-build") {if(p.completed==0)benchmark::begin_allocations();else if(p.completed==13)work=benchmark::end_allocations();}};
    const auto retained=load_project_read_view(root,&measure);testing::check_model(retained,snapshot.project(),true);
    const auto samples=std::min<std::uint64_t>(48,work.calls);require(samples>1,"Owned loader failure control inactive");
    for(std::uint64_t i=0;i<samples;++i) {
        const auto point=i*(work.calls-1)/(samples-1);NativeTaskControl control;bool injected=false,refused=false;
        control.progress=[&](const NativeTaskProgress& p) {if(p.phase=="native-model-build" && p.completed==0)benchmark::fail_allocation_after(point);};
        try {(void)load_project_read_view(root,&control);} catch(const std::bad_alloc&) {refused=true;}
        catch(...) {benchmark::end_allocation_failure();throw;}
        injected=benchmark::end_allocation_failure();require(injected && refused,"Mandatory private conversion allocation did not refuse");
        testing::check_model(load_project_read_view(root),snapshot.project(),true);testing::check_model(retained,snapshot.project(),true);
    }
    require(load_project_snapshot(root).project().files==original && retained.work_stats().legacy_materializations==0,"Owned failure/retry changed files or materialized its source");
    std::cout<<"Owned conversion mandatory allocation refusals/retries: "<<samples<<" positions\n";
}
#endif
static_assert(!std::is_constructible_v<ParsedProjectInput,Project>);
}
int main(int argc, char** argv)
{
    try {
        if(argc==3 && std::string_view(argv[1])=="--prepare-recovery")return prepared_child(argv[2]);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return ::diffzilla::test::run(argc, argv, {
        {"consuming_storage", consuming_storage},
        {"owned_load", [] { ::diffzilla::test::TempDir d; owned_load(d.path()/"source"); }},
        {"qualified_conversion_work", [] { ::diffzilla::test::TempDir d; qualified_conversion_work(d.path()/"work"); }},
        {"recovery_and_rejections", [argv] { ::diffzilla::test::TempDir d; recovery_and_rejections(d.path()/"recovery",fs::absolute(argv[0])); }},
#ifdef DIFFZILLA_ENABLE_ALLOCATION_FAILURES
        {"failure_positions", [] { ::diffzilla::test::TempDir d; failure_positions(d.path()/"faults"); }},
#endif
    });
}
