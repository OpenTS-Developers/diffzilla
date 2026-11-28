#include "diffzilla/service_jobs.hpp"
#include "synthetic_pe.hpp"
#include "../src/rpc_codec.hpp"
#include "test_case.hpp"
#include <condition_variable>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>

namespace {
using namespace diffzilla;
namespace fs=std::filesystem;
using rpc::Json;
void require(bool value,std::string_view message) { diffzilla::test::need(value,message); }
template<class F> void refuses(F&& f,ServiceErrorCode code) {
    try { f(); } catch(const ServiceError& e) { require(e.code()==code,e.what()); return; }
    throw std::runtime_error("Expected service refusal");
}
void write(const fs::path& p,std::string_view bytes) { std::ofstream f(p,std::ios::binary); f.exceptions(std::ios::failbit|std::ios::badbit); f.write(bytes.data(),std::streamsize(bytes.size())); }
std::string read(const fs::path& p) { std::ifstream f(p,std::ios::binary); return {std::istreambuf_iterator<char>(f),{}}; }
struct Fixture {
    fs::path root,project,image;
    explicit Fixture(bool scan_code = false) {
        auto prefix="diffzilla-jobs-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        for(unsigned i=0;i<100;++i) { root=fs::temp_directory_path()/(prefix+"-"+std::to_string(i)); if(fs::create_directory(root)) break; }
        project=root/"project"; image=root/"image.exe";
        auto bytes=testing::SyntheticPe{}.build(); write(image,{reinterpret_cast<const char*>(bytes.data()),bytes.size()}); auto pe=parse_pe(bytes);
        Project p; p.id="project"; p.name="Jobs fixture"; p.image={"image","synthetic.exe",pe.sha256(),pe.image_base(),pe.image_size()};
        p.sections={{"section",".data",Rva{0x3000},0x3200}};
        p.modules={{"module","main","main.obj","modules/main.toml"}};
        p.contributions={{"data","module","section",Rva{0x3000},0x20,SectionKind::Data,4}};
        p.symbols={{"symbol","_fixture","","data",Rva{0x3000},SymbolBinding::External,SymbolKind::Data,4}};
        if (scan_code) {
            p.sections.push_back({"text", ".text", Rva{0x1000}, 0x1200});
            p.contributions.push_back({"code", "module", "text", Rva{0x1000}, 0xd, SectionKind::Code, 1});
            p.symbols.push_back({"entry", "_scan", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function});
        }
        save_project_new(p,project);
    }
    ~Fixture() { std::error_code e; fs::remove_all(root,e); }
    ServiceRoots roots() const { return {{root},{root},{root},{root}}; }
    ProjectInfo open(MappingService& s) { return s.open_project(project,image); }
};
struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    unsigned arrived=0;
    bool released=false;
    void enter() { std::unique_lock lock(mutex); ++arrived; cv.notify_all(); cv.wait(lock,[&]{return released;}); }
    void wait(unsigned n=1) { std::unique_lock lock(mutex); require(cv.wait_for(lock,std::chrono::seconds(10),[&]{return arrived>=n;}),"Checkpoint did not arrive"); }
    void release() { std::lock_guard lock(mutex); released=true; cv.notify_all(); }
    ~Gate() { release(); }
};
// Declared after the manager so an assertion also unblocks its destructor.
struct Release { Gate& g; ~Release() { g.release(); } };
bool terminal(JobState s) { return s!=JobState::Queued && s!=JobState::Running && s!=JobState::Publishing; }
JobInfo wait(ServiceJobs& jobs,JobHandle h) {
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
    do { auto info=jobs.status(h); if(terminal(info.state)) return info; std::this_thread::sleep_for(std::chrono::milliseconds(1)); } while(std::chrono::steady_clock::now()<deadline);
    throw std::runtime_error("Job did not complete");
}
void succeeded(ServiceJobs& jobs,JobHandle h) { auto i=wait(jobs,h); require(i.state==JobState::Succeeded,i.error); }
DraftInfo rename(MappingService& s,SnapshotHandle snapshot,std::string name) {
    auto d=s.begin_draft(snapshot); SymbolPatch patch; patch.name=std::move(name);
    std::vector<Operation> ops{SymbolOperation{"symbol",EditMode::Update,patch}};
    return s.apply(d.handle,d.generation,ops,"Rename fixture").draft;
}

void pool_admission_cancel_and_lifetime() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); Gate gate;
    ServiceJobOptions o; o.limits.workers=2; o.limits.queued=1;
    o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind) { if(point==ServiceJobPoint::BeforeRun) gate.enter(); };
    ServiceJobs jobs(s,o); Release release{gate};
    auto one=jobs.start_check(p.snapshot.handle); gate.wait(); auto two=jobs.start_check(p.snapshot.handle);
    gate.wait(2);
    auto queued=jobs.start_check(p.snapshot.handle);
    refuses([&]{ jobs.start_check(p.snapshot.handle); },ServiceErrorCode::LimitExceeded);
    require(jobs.cancel(queued.handle).state==JobState::Cancelled,"Queued cancel is terminal");
    auto replacement=jobs.start_check(p.snapshot.handle);
    s.close_snapshot(p.snapshot.handle); s.close_project(p.handle);
    require(jobs.cancel(one.handle).cancel_requested,"Running cancel requests stop"); gate.release();
    require(wait(jobs,one.handle).state==JobState::Cancelled,"Running cancellation precedes native work");
    succeeded(jobs,two.handle); succeeded(jobs,replacement.handle);
    require(jobs.status(two.handle).input_digest==p.snapshot.digest,"Pinned input survives handle close");
    jobs.close(two.handle); refuses([&]{ jobs.status(two.handle); },ServiceErrorCode::InvalidHandle);
}

void native_proof_resource_failure_classification() {
    Fixture f; MappingService service(f.roots()); const auto project=f.open(service);
    ServiceJobOptions options;
    options.checkpoint=[](ServiceJobPoint point,JobHandle,JobKind) {
        if(point==ServiceJobPoint::BeforeRun) throw ExportLimitError("Native proof resource admission refused");
    };
    ServiceJobs jobs(service,options);
    const auto job=jobs.start_check(project.snapshot.handle);
    const auto outcome=wait(jobs,job.handle);
    require(outcome.state==JobState::Failed && outcome.error_code=="limit_exceeded"
        && outcome.result_rows==0 && outcome.publication==JobPublication::None,
        "Native proof exhaustion became a generic job failure or partial result");
    require(load_project_snapshot(f.project).project().digest==project.snapshot.digest,
        "Resource failure changed canonical mapping files");
}

void job_error_text_replaces_invalid_utf8() {
    Fixture f; MappingService service(f.roots()); const auto project=f.open(service);
    ServiceJobOptions options;
    options.checkpoint=[](ServiceJobPoint point,JobHandle,JobKind) {
        if(point==ServiceJobPoint::BeforeRun) throw std::runtime_error(std::string("bad \xff byte"));
    };
    ServiceJobs jobs(service,options);
    const auto outcome=wait(jobs,jobs.start_check(project.snapshot.handle).handle);
    require(outcome.state==JobState::Failed && outcome.error_code=="job_failed","Failing checkpoint did not fail the job");
    require(outcome.error.find('\xff')==std::string::npos && outcome.error.find("\xef\xbf\xbd")!=std::string::npos,
        "Invalid UTF-8 in the error text was not replaced");
    (void)Json(outcome.error).dump();
}

void publication_cancellation_and_reservation() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); Gate gate;
    ServiceJobOptions o; o.limits.workers=1;
    o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind) { if(point==ServiceJobPoint::BeforePublish) gate.enter(); };
    ServiceJobs jobs(s,o); Release release{gate};
    auto output=f.root/"cancelled-export"; auto j=jobs.start_export(p.snapshot.handle,output);
    gate.wait(); require(!fs::exists(output),"Publication has not happened at barrier");
    refuses([&]{jobs.start_repack(p.snapshot.handle,output);},ServiceErrorCode::ProjectBusy);
    { ServiceJobs other(s); refuses([&]{other.start_repack(p.snapshot.handle,output);},ServiceErrorCode::ProjectBusy); }
    { ServiceJobs other(s); refuses([&]{other.start_repack(p.snapshot.handle,output);},ServiceErrorCode::ProjectBusy); }
    jobs.cancel(j.handle); gate.release(); require(wait(jobs,j.handle).state==JobState::Cancelled,"Prepublication cancellation wins");
    require(!fs::exists(output),"Cancelled export has no published output");
    auto retry=jobs.start_export(p.snapshot.handle,output); succeeded(jobs,retry.handle);
    require(jobs.cancel(retry.handle).state==JobState::Succeeded,"Late cancellation preserves completion");
    refuses([&]{jobs.start_export(p.snapshot.handle,output);},ServiceErrorCode::InvalidPath);
    refuses([&]{jobs.start_repack(p.snapshot.handle,f.project/"canonical-output");},ServiceErrorCode::InvalidPath);
    refuses([&]{jobs.start_repack(p.snapshot.handle,f.root.parent_path()/"outside-jobs");},ServiceErrorCode::InvalidPath);
    auto foreign=f.root/"foreign"; save_project_new(s.get_saved_snapshot(p.snapshot.handle).project(),foreign);
    refuses([&]{jobs.start_repack(p.snapshot.handle,foreign/"canonical-output");},ServiceErrorCode::InvalidPath);
}

void publication_return_refuses_cancel() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); Gate gate;
    ServiceJobOptions o; o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind) { if(point==ServiceJobPoint::AfterPublish) gate.enter(); };
    ServiceJobs jobs(s,o); Release release{gate};
    auto j=jobs.start_repack(p.snapshot.handle,f.root/"repacked"); gate.wait();
    auto i=jobs.cancel(j.handle); require(i.state==JobState::Publishing && !i.can_cancel && !i.cancel_requested,"Publishing atomically refuses cancellation");
    gate.release(); succeeded(jobs,j.handle);
}

void pinned_export_scan_and_exact_reversal() {
    Fixture f; write(f.project/"project.toml","# Exact original bytes retained by reversal\n"+read(f.project/"project.toml"));
    MappingService s(f.roots()); auto p=f.open(s); Gate gate;
    ServiceJobOptions o; o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind kind) { if(point==ServiceJobPoint::BeforeRun && kind==JobKind::Export) gate.enter(); };
    ServiceJobs jobs(s,o); Release release{gate};
    auto before=s.get_saved_snapshot(p.snapshot.handle).project().files;
    auto first=jobs.start_export(p.snapshot.handle,f.root/"first"); gate.wait();
    auto d=rename(s,p.snapshot.handle,"_changed"); auto committed=s.commit(p.handle,{d.handle,d.generation,"edit-1","Concurrent edit"});
    require(committed.status==OperationStatus::Committed,"Concurrent commit succeeds"); gate.release(); succeeded(jobs,first.handle);
    auto second=jobs.start_export(p.snapshot.handle,f.root/"second"); succeeded(jobs,second.handle);
    require(jobs.status(first.handle).input_digest==p.snapshot.digest,"Export keeps captured digest");
    for(const auto& item:fs::recursive_directory_iterator(f.root/"first")) if(item.is_regular_file()) {
        auto relative=item.path().lexically_relative(f.root/"first"); require(read(item.path())==read(f.root/"second"/relative),"Pinned exports have identical bytes");
    }
    auto page=jobs.results(first.handle,{0,1}); require(page.entries.size()==1 && page.next_offset.has_value(),"Results page contains continuation");
    require(jobs.status(first.handle).export_summary->units.empty(),"Status retains counts without unit copies");
    auto scan=jobs.start_scan(committed.snapshot->handle,ScanScope{"","data"}); succeeded(jobs,scan.handle);
    require(load_project_snapshot(f.project).project().digest==committed.after_digest,"Scan does not publish mappings");
    auto dirty=rename(s,committed.snapshot->handle,"_dirty");
    refuses([&]{jobs.apply_scan(scan.handle,dirty.handle,dirty.generation,"Reject dirty scan");},ServiceErrorCode::Conflict);
    auto clean=s.begin_draft(committed.snapshot->handle);
    refuses([&]{jobs.apply_scan(scan.handle,clean.handle,clean.generation+1,"Reject generation");},ServiceErrorCode::StaleGeneration);
    auto applied=jobs.apply_scan(scan.handle,clean.handle,clean.generation,"Apply proposal");
    require(applied.draft.base_digest==committed.after_digest,"Scan proposal applies to exact saved base");
    s.discard(applied.draft.handle,applied.draft.generation);
    auto reversed=s.begin_reversal(p.handle,committed.receipt_id,"Exact reverse");
    auto restored=s.commit(p.handle,{reversed.handle,reversed.generation,"reverse-1","Exact reverse"});
    require(restored.status==OperationStatus::Committed && load_project_snapshot(f.project).project().files==before,"Reversal publishes exact captured bytes");
    refuses([&]{s.begin_reversal(p.handle,committed.receipt_id,"Old reversal");},ServiceErrorCode::Conflict);
}
void scan_replay_keeps_a_later_gui_local_save() {
    Fixture f(true); MappingService service(f.roots()); const auto opened=f.open(service);
    ServiceJobs jobs(service);
    const auto scan=jobs.start_scan(opened.snapshot.handle,ScanScope{"","code"}); succeeded(jobs,scan.handle);
    const auto clean=service.begin_draft(opened.snapshot.handle);
    const auto applied=jobs.apply_scan(scan.handle,clean.handle,clean.generation,"Apply proposal");
    const std::string local="schema_version=1\nrebuilt_root='../machine-after-scan'\n";
    auto base=load_project_snapshot(f.project); auto model=base.project();
    model.diff_configuration=with_local_text(model.diff_configuration,local);
    (void)commit_project_changes(base,prepare_project_changes(base,model,"GUI local save"));
    const auto saved=service.commit(opened.handle,{applied.draft.handle,applied.draft.generation,"scan-after-local","Scan after local save"});
    require(saved.status==OperationStatus::Committed && load_project(f.project).diff_configuration.local_text()==local,
            "Scan replay lost or refused the GUI's local settings");
}

void scan_saves_a_legacy_targetless_relocation() {
    Fixture f(true);
    const auto initial = load_project_snapshot(f.project);
    auto draft = initial.project();
    draft.references.push_back({"legacy", "data", Rva{0x3010}, RelocationKind::Dir32, {}, 0,
                                Rva{0x3004}, ReferenceState::Accepted});
    (void)commit_project_changes(initial, prepare_project_changes(initial, draft, "Save fixture relocation"));
    const auto path = f.project / "project.toml";
    auto legacy = read(path);
    const std::string marker = "relocation_targets_version = 1\n";
    const auto at = legacy.find(marker);
    require(at != legacy.npos, "Initial save did not add the version key");
    legacy.erase(at, marker.size());
    write(path, legacy);

    MappingService service(f.roots());
    const auto opened = f.open(service);
    ServiceJobs jobs(service);
    const auto scan = jobs.start_scan(opened.snapshot.handle, ScanScope{"", "code"});
    succeeded(jobs, scan.handle);
    auto clean = service.begin_draft(opened.snapshot.handle);
    const auto applied = jobs.apply_scan(scan.handle, clean.handle, clean.generation, "Apply scan to legacy mapping");
    require(applied.operation.changed, "The scan did not produce a change to replay");
    require(read(path) == legacy, "Applying a scan to a draft wrote the marker before commit");
    const auto saved = service.commit(opened.handle, {applied.draft.handle, applied.draft.generation,
                                                       "scan-on-legacy", "Save scan"});
    require(saved.status == OperationStatus::Committed && read(path).find(marker) != std::string::npos,
            "Service did not replay and save the scan and the version key");
}

void sealed_reversal_current_after_fence() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s);
    auto changed=rename(s,p.snapshot.handle,"_first"); auto first=s.commit(p.handle,{changed.handle,changed.generation,"first","First rename"});
    auto reversed=s.begin_reversal(p.handle,first.receipt_id,"Sealed reversal");
    refuses([&]{s.undo(reversed.handle,reversed.generation);},ServiceErrorCode::InvalidRequest);
    refuses([&]{s.rebase(reversed.handle,reversed.generation);},ServiceErrorCode::InvalidRequest);
    SymbolPatch patch; patch.name="_forbidden"; std::vector<Operation> ops{SymbolOperation{"symbol",EditMode::Update,patch}};
    refuses([&]{s.apply(reversed.handle,reversed.generation,ops,"Edit sealed reversal");},ServiceErrorCode::InvalidRequest);
    auto later=rename(s,first.snapshot->handle,"_later"); auto second=s.commit(p.handle,{later.handle,later.generation,"second","Advance exact after"});
    auto bytes=load_project_snapshot(f.project).project().files;
    refuses([&]{s.commit(p.handle,{reversed.handle,reversed.generation,"stale-reversal","Refuse stale reversal"});},ServiceErrorCode::Conflict);
    require(load_project_snapshot(f.project).project().files==bytes && load_project_snapshot(f.project).project().digest==second.after_digest,"Stale sealed reversal cannot overwrite a newer save");
}

void limits_shutdown_restart_and_tamper() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); JobHandle artifact,closed; fs::path tampered_path; std::string original_bytes;
    {
        ServiceJobs jobs(s); auto j=jobs.start_export(p.snapshot.handle,f.root/"artifact"); succeeded(jobs,j.handle); artifact=j.handle;
        auto c=jobs.start_check(p.snapshot.handle); succeeded(jobs,c.handle); closed=c.handle; jobs.close(c.handle);
    }
    {
        ServiceJobs jobs(s); auto listing=jobs.list(p.handle); require(listing.total==1,"Closed tombstone is excluded after restart");
        require(jobs.status(artifact).state==JobState::Succeeded,"Owned publication proof and hashes survive restart");
        refuses([&]{jobs.status(closed);},ServiceErrorCode::InvalidHandle);
        auto rows=jobs.results(artifact); bool modified=false;
        for(const auto& row:rows.entries) if(auto file=std::get_if<JobArtifact>(&row)) { tampered_path=file->path; original_bytes=read(file->path); write(file->path,"tampered"); modified=true; break; }
        require(modified,"Artifact row is retained");
    }
    {
        ServiceJobs jobs(s); jobs.list(p.handle); require(jobs.status(artifact).state==JobState::ArtifactUnknown,"Tampered bytes revoke completed artifact claim");
    }
    write(tampered_path,original_bytes);
    auto dir=s.capture_input(p.snapshot.handle).job_state_directory();
    auto journal=dir/(artifact.value+".json"); auto original=Json::parse(read(journal));
    for(auto state:{JobState::Queued,JobState::Running,JobState::Publishing}) {
        auto record=original; record["state"]=int(state); record["proof"]=false; write(journal,record.dump());
        ServiceJobs jobs(s); jobs.list(p.handle);
        require(jobs.status(artifact).state==(state==JobState::Publishing?JobState::ArtifactUnknown:JobState::Interrupted),"Restart never resumes prior work or infers publication from bytes");
    }
    write(journal,original.dump());
    { auto unowned=original; unowned["proof"]=false; write(journal,unowned.dump()); ServiceJobs jobs(s); jobs.list(p.handle);
        require(jobs.status(artifact).state==JobState::ArtifactUnknown,"Matching artifacts without publication proof cannot establish ownership"); }
    write(journal,original.dump());
    {
        ServiceJobOptions o; o.limits.result_rows=1; ServiceJobs jobs(s,o);
        // Existing larger journals are explicitly refused rather than silently truncated.
        refuses([&]{jobs.list(p.handle);},ServiceErrorCode::LimitExceeded);
    }
    {
        auto bad=original; bad["extra"]=true; write(journal,bad.dump()); ServiceJobs jobs(s);
        refuses([&]{jobs.list(p.handle);},ServiceErrorCode::InvalidRequest);
    }
    for(const auto& field:{"version","state"}) {
        auto bad=original; bad[field]=1.0; write(journal,bad.dump()); ServiceJobs jobs(s);
        refuses([&]{jobs.list(p.handle);},ServiceErrorCode::InvalidRequest);
    }
    for(const auto& malformed:{Json(2.0),Json("2"),Json(-2),Json(nullptr)}) {
        auto bad=original; bad["version"]=malformed; write(journal,bad.dump()); ServiceJobs jobs(s);
        bool ordinary=false;
        try { jobs.list(p.handle); } catch(const ServiceError& e) {
            ordinary=e.code()==ServiceErrorCode::InvalidRequest && std::string(e.what()).find("another journal version")==std::string::npos;
        }
        require(ordinary,"A malformed journal version is refused as a malformed journal, not as another version");
    }
    require(original.at("version")==2,"Journals are written in version 2");
    for(const auto version:{1,3}) {
        auto other=original; other["version"]=version; write(journal,other.dump()); ServiceJobs jobs(s);
        bool named=false;
        try { jobs.list(p.handle); } catch(const ServiceError& e) {
            const std::string message=e.what();
            named=e.code()==ServiceErrorCode::InvalidRequest && message.find(artifact.value+".json")!=std::string::npos
                && message.find("can be deleted")!=std::string::npos;
        }
        require(named,"A journal of another version is refused by its path, with the advice that it can be deleted");
    }
    {
        // Deleting the refused journal is the cleanup: the project lists and accepts jobs again.
        fs::remove(journal); ServiceJobs jobs(s); require(jobs.list(p.handle).total==0,"A deleted journal leaves no job");
        auto c=jobs.start_check(p.snapshot.handle); succeeded(jobs,c.handle); jobs.close(c.handle);
    }
    write(journal,original.dump());
    { auto bad=original; bad.erase("rows"); write(journal,bad.dump()); ServiceJobs jobs(s);
        refuses([&]{jobs.list(p.handle);},ServiceErrorCode::InvalidRequest); }
    write(journal,original.dump());
}

void shutdown_drains_and_result_exhaustion() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s);
    {
        ServiceJobOptions o; o.limits.result_rows=1; ServiceJobs jobs(s,o);
        auto j=jobs.start_export(p.snapshot.handle,f.root/"too-many-results"); auto i=wait(jobs,j.handle);
        require(i.state==JobState::Failed && i.error.find("capacity")!=std::string::npos && !fs::exists(f.root/"too-many-results"),"Exhausted export results refuse before publication");
        require(jobs.results(j.handle).entries.empty(),"Result overflow does not retain a truncated prefix");
    }
    {
        Gate gate; ServiceJobOptions o; o.limits.workers=1;
        o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind){ if(point==ServiceJobPoint::BeforeRun) gate.enter(); };
        auto jobs=std::make_unique<ServiceJobs>(s,o); auto a=jobs->start_check(p.snapshot.handle); gate.wait(); auto b=jobs->start_check(p.snapshot.handle);
        jobs->cancel(a.handle); jobs->cancel(b.handle);
        std::thread shutdown([&]{ jobs.reset(); }); gate.release(); shutdown.join();
        ServiceJobs recovered(s); recovered.list(p.handle);
        require(terminal(recovered.status(a.handle).state) && recovered.status(b.handle).state==JobState::Cancelled,"Shutdown cancels queued work and drains workers");
    }
}
void retained_and_journal_limits() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s);
    ServiceJobOptions o; o.limits.retained=1; o.limits.journal_entries_per_project=1; ServiceJobs jobs(s,o);
    auto j=jobs.start_check(p.snapshot.handle); succeeded(jobs,j.handle);
    refuses([&]{jobs.start_check(p.snapshot.handle);},ServiceErrorCode::LimitExceeded);
    jobs.close(j.handle);
    for(unsigned n=0;n<4;++n) {
        auto next=jobs.start_check(p.snapshot.handle); succeeded(jobs,next.handle); jobs.close(next.handle);
    }
    { ServiceJobs restarted(s,o); auto next=restarted.start_check(p.snapshot.handle); succeeded(restarted,next.handle); restarted.close(next.handle); }
    Fixture small; MappingService tiny(small.roots()); auto opened=small.open(tiny); ServiceJobOptions limited; limited.limits.journal_bytes=8;
    ServiceJobs bounded(tiny,limited); refuses([&]{bounded.start_check(opened.snapshot.handle);},ServiceErrorCode::LimitExceeded);
}
void unicode_reservations_and_page_bounds() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); Gate gate;
    ServiceJobOptions o; o.limits.workers=1;
    o.checkpoint=[&](ServiceJobPoint point,JobHandle,JobKind){ if(point==ServiceJobPoint::BeforeRun) gate.enter(); };
    ServiceJobs jobs(s,o); Release release{gate};
    auto first=f.root/fs::path(std::u8string(u8"ä-package"));
    auto j=jobs.start_export(p.snapshot.handle,first); gate.wait();
#ifdef _WIN32
    auto equivalent=f.root/fs::path(std::u8string(u8"Ä-package"))/"nested";
    refuses([&]{jobs.start_repack(p.snapshot.handle,equivalent);},ServiceErrorCode::ProjectBusy);
    require(!fs::exists(first),"Unicode-equivalent reservation refuses before publication");
#endif
    gate.release(); succeeded(jobs,j.handle);
    auto page=jobs.results(j.handle);
    refuses([&]{jobs.results(j.handle,{page.total+1,1});},ServiceErrorCode::InvalidRequest);
    auto list=jobs.list(p.handle);
    refuses([&]{jobs.list(p.handle,{list.total+1,1});},ServiceErrorCode::InvalidRequest);
    require(jobs.results(j.handle,{page.total,1}).entries.empty(),"End-of-results is an empty valid page");
}

void final_journal_failure_is_not_success() {
    for(auto kind:{JobKind::Check,JobKind::Export}) {
        Fixture f; MappingService s(f.roots()); auto p=f.open(s);
        auto directory=s.capture_input(p.snapshot.handle).job_state_directory();
        ServiceJobOptions o;
        o.checkpoint=[&](ServiceJobPoint point,JobHandle h,JobKind current) {
            if(current==kind && point==(kind==JobKind::Check?ServiceJobPoint::BeforeRun:ServiceJobPoint::AfterPublish)) {
                auto path=directory/(h.value+".json");
                require(fs::remove(path),"Fault injection removes only the known owned journal");
                require(fs::create_directory(path),"Fault injection occupies the journal path");
            }
        };
        ServiceJobs jobs(s,o);
        auto j=kind==JobKind::Check?jobs.start_check(p.snapshot.handle):jobs.start_export(p.snapshot.handle,f.root/"published");
        auto result=wait(jobs,j.handle);
        require(result.state==(kind==JobKind::Check?JobState::Failed:JobState::ArtifactUnknown),"Failed final persistence cannot report success");
        require(!result.error.empty() && !result.error_code.empty(),"Storage failure has an explicit typed outcome");
        if(kind==JobKind::Export) require(fs::is_directory(f.root/"published"),"Unknown outcome does not erase owned publication");
        refuses([&]{jobs.close(j.handle);},ServiceErrorCode::InvalidPath);
        require(fs::is_directory(directory/(j.handle.value+".json")),"Closing cannot erase an unowned storage directory");
    }
    Fixture f; MappingService s(f.roots()); auto p=f.open(s);
    ServiceJobOptions o; o.checkpoint=[](ServiceJobPoint point,JobHandle,JobKind) {
        if(point==ServiceJobPoint::OutcomeStored) throw std::runtime_error("Reply lost after durable outcome");
    };
    ServiceJobs jobs(s,o); auto j=jobs.start_check(p.snapshot.handle); succeeded(jobs,j.handle);
}

void rebuilt_suffix_capture_has_no_temporary_collision() {
    Fixture f; auto base=load_project_snapshot(f.project); auto p=base.project();
    p.modules[0].object_path="unit.obj.next";
    p.modules.push_back({"zz","second","unit.obj","modules/zz.toml"});
    p.contributions.push_back({"data-second","zz","section",Rva{0x3040},0x10,SectionKind::Data,4});
    p.symbols.push_back({"second-symbol","_second","","data-second",Rva{0x3040},SymbolBinding::External,SymbolKind::Data,4});
    auto project=f.root/"paired-project"; save_project_new(p,project);
    auto image=load_pe(f.image); auto snapshot=load_project_snapshot(project);
    auto generated=f.root/"generated"; export_project(snapshot,image,generated);
    auto rebuilt=f.root/"rebuilt"; fs::create_directory(rebuilt);
    auto first=read(generated/"objects"/"unit.obj.next"),second=read(generated/"objects"/"unit.obj");
    require(first!=second,"Distinct rebuilt objects make omitted pairing observable");
    write(rebuilt/"unit.obj.next",first); write(rebuilt/"unit.obj",second);
    MappingService s(f.roots()); auto opened=s.open_project(project,f.image); ServiceJobs jobs(s);
    auto j=jobs.start_export(opened.snapshot.handle,f.root/"paired",{},rebuilt); succeeded(jobs,j.handle);
    std::size_t paired=0;
    for(const auto& row:jobs.results(j.handle).entries) if(auto unit=std::get_if<ExportUnit>(&row)) {
        auto expected=unit->module_id=="module"?first:second;
        require(!unit->rebuilt_path.empty() && unit->rebuilt_sha256==sha256(expected),"All captured suffix paths preserve their pairing hashes");
        require(read(f.root/"paired"/fs::path(unit->rebuilt_path))==expected,"Paired output retains exact input bytes"); ++paired;
    }
    require(paired==2,"Both legitimate object paths were paired");
}

void redirected_private_cleanup_preserves_foreign_tree() {
    {
        Fixture f; MappingService s(f.roots()); auto p=f.open(s);
        auto probe=f.root/"probe",foreign=f.root/"foreign"; fs::create_directory(foreign);
        std::error_code error; fs::create_directory_symlink(foreign,probe,error);
        if(error) { std::cout<<"SKIP private cleanup redirect: "<<error.message()<<'\n'; return; }
        fs::remove(probe);
        auto jobs_directory=s.capture_input(p.snapshot.handle).job_state_directory();
        auto parked=jobs_directory.parent_path()/"parked-jobs";
        auto snapshot=s.get_saved_snapshot(p.snapshot.handle); auto image=s.get_image(p.snapshot.handle);
        export_module(snapshot,*image,"module",f.root/"rebuilt-source");
        const auto target=f.root/"rebuilt-source"/"objects"/"main.obj";
        fs::path foreign_stage;
        ServiceJobOptions o;
        o.checkpoint=[&](ServiceJobPoint point,JobHandle h,JobKind current) {
            if(point!=ServiceJobPoint::BeforePublish || current!=JobKind::Export) return;
            auto stage=jobs_directory/(h.value+".rebuilt"); foreign_stage=foreign/stage.filename();
            fs::copy(stage,foreign_stage,fs::copy_options::recursive); write(foreign_stage/"sentinel","foreign-owned");
            fs::rename(jobs_directory,parked); fs::create_directory_symlink(foreign,jobs_directory);
        };
        {
            ServiceJobs jobs(s,o);
            auto j=jobs.start_export(p.snapshot.handle,f.root/"output","module",target);
            auto result=wait(jobs,j.handle);
            require(result.state==JobState::Failed && !fs::exists(f.root/"output"),"Redirected publication is refused");
            require(read(foreign_stage/"sentinel")=="foreign-owned","Cleanup cannot follow redirected private ancestors");
            fs::remove(jobs_directory); fs::rename(parked,jobs_directory);
            require(fs::is_directory(jobs_directory/foreign_stage.filename()),"Unsafe cleanup leaves original staging for explicit recovery");
        }
    }
}

std::vector<std::pair<std::string,Json>> diff_rows(const JobPage& page) {
    std::vector<std::pair<std::string,Json>> rows;
    for(const auto& row:page.entries) if(auto d=std::get_if<JobDiffRow>(&row)) rows.emplace_back(d->kind,Json::parse(d->json));
    return rows;
}
void diff_rows_capture_and_restart() {
    Fixture f; MappingService s(f.roots()); auto p=f.open(s); JobHandle matched_handle; std::vector<std::pair<std::string,Json>> matched_rows;
    {
        ServiceJobs jobs(s);
        auto exported=jobs.start_export(p.snapshot.handle,f.root/"package"); succeeded(jobs,exported.handle);
        auto missing=jobs.start_diff(p.snapshot.handle); succeeded(jobs,missing.handle);
        auto rows=diff_rows(jobs.results(missing.handle,{0,100}));
        require(rows.size()>=3 && rows.front().first=="diff_summary" && rows.front().second.at("schema")=="diffzilla.diff-report"
                    && !rows.front().second.contains("units") && rows.at(1).first=="diff_unit","Diff rows keep the report order");
        require(rows.at(1).second.at("object_sha256").is_null(),"Without rebuilt input no object is read");
        auto matched=jobs.start_diff(p.snapshot.handle,{"module",{},f.root/"package"/"objects"}); succeeded(jobs,matched.handle);
        matched_rows=diff_rows(jobs.results(matched.handle,{0,100})); matched_handle=matched.handle;
        const auto unit=std::ranges::find(matched_rows,std::string("diff_unit"),&std::pair<std::string,Json>::first);
        const auto object=read(f.root/"package"/"objects"/"main.obj");
        require(unit!=matched_rows.end() && unit->second.at("object_sha256")==sha256(object)
                    && unit->second.at("summary").at("data").at("target_bytes")==4,"Captured exported object is compared for its unit");
        require(std::ranges::count(matched_rows,std::string("diff_symbol"),&std::pair<std::string,Json>::first)==1,"Symbol row is retained");
        require(jobs.status(matched.handle).input_digest==p.snapshot.digest,"Diff keeps the captured digest");
        auto one=jobs.start_diff(p.snapshot.handle,{"module","symbol",f.root/"package"/"objects",64}); succeeded(jobs,one.handle);
        auto selected=diff_rows(jobs.results(one.handle,{0,100}));
        const auto symbol=std::ranges::find(selected,std::string("diff_symbol"),&std::pair<std::string,Json>::first);
        require(symbol!=selected.end() && symbol->second.at("symbol_id")=="symbol" && symbol->second.at("rows").is_array()
                    && !symbol->second.at("rows").empty(),"Selected symbol carries bounded comparison rows");
        require(!symbol->second.contains("data_view"),"No data view is rendered unless requested");
        const auto unified=symbol->second.at("unified").get<std::string>();
        require(unified.starts_with("--- original/") && unified.find("\n+++ rebuilt/")!=std::string::npos,
                "Selected symbol carries its rows as a unified diff");
        require(std::ranges::none_of(matched_rows,[](const auto& row){return row.first=="diff_symbol" && row.second.contains("unified");}),
                "Only a selected symbol carries a unified diff");
        auto viewed=jobs.start_diff(p.snapshot.handle,{"module","symbol",f.root/"package"/"objects",64,"words"}); succeeded(jobs,viewed.handle);
        const auto view_rows=diff_rows(jobs.results(viewed.handle,{0,100}));
        const auto view=std::ranges::find(view_rows,std::string("diff_symbol"),&std::pair<std::string,Json>::first);
        require(view!=view_rows.end() && view->second.at("data_view").at("mode")=="words"
                    && view->second.at("data_view").at("word_size")==4 && view->second.at("data_view").at("rows").is_array()
                    && !view->second.at("data_view").at("rows").empty(),"Data symbol carries the requested data view");
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module",{},{},64,"hex"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module","symbol",{},0,"hex"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module","symbol",{},64,"octal"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module","symbol",{},64,"hex","ebcdic"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module","symbol",{},64,"words",{},3});},ServiceErrorCode::InvalidRequest);
        auto fixed=jobs.start_diff(p.snapshot.handle,{"module","symbol",f.root/"package"/"objects",0,{},{},4,true}); succeeded(jobs,fixed.handle);
        const auto fix_rows=diff_rows(jobs.results(fixed.handle,{0,100}));
        const auto fixes=std::ranges::find(fix_rows,std::string("diff_fixes"),&std::pair<std::string,Json>::first);
        require(fixes!=fix_rows.end() && fixes->second.at("symbol_id")=="symbol" && fixes->second.at("fixes").is_array()
                    && fixes->second.at("unavailable").is_array(),
                "Requested fixes are listed for the symbol");
        for(const auto& fix:fixes->second.at("fixes"))
            require(fix.contains("kind") && fix.contains("status") && fix.contains("safety") && fix.contains("command"),"Fix entries name their kind and safety");
        require(std::ranges::any_of(fixes->second.at("fixes"),[](const Json& fix){ return fix.at("kind")=="alignment"; }),
                "The symbol's contribution has alignment evidence");
        require(std::ranges::count(diff_rows(jobs.results(viewed.handle,{0,100})),std::string("diff_fixes"),&std::pair<std::string,Json>::first)==0,
                "Fixes are listed only when requested");
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module",{},{},0,{},{},4,true});},ServiceErrorCode::InvalidRequest);
        auto none=jobs.start_diff(p.snapshot.handle,{"module","other",f.root/"package"/"objects"}); succeeded(jobs,none.handle);
        require(std::ranges::count(diff_rows(jobs.results(none.handle,{0,100})),std::string("diff_symbol"),&std::pair<std::string,Json>::first)==0,
                "Symbol filter drops other symbols");
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"absent"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{{},"symbol"});},ServiceErrorCode::InvalidRequest);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{"module",{},{},4097});},ServiceErrorCode::LimitExceeded);
        refuses([&]{jobs.start_diff(p.snapshot.handle,{{},{},f.root/"package"/"objects"/"main.obj"});},ServiceErrorCode::InvalidPath);
        // Captured bytes, not the later file, are compared.
        write(f.root/"package"/"objects"/"main.obj","changed after capture");
    }
    ServiceJobs restarted(s); restarted.list(p.handle);
    require(diff_rows(restarted.results(matched_handle,{0,100}))==matched_rows,"Diff rows survive a restart unchanged");
}
}
#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
    if(!diffzilla::test::runner_arguments(argc,argv)) { std::cerr<<"Unknown arguments\n"; return 2; }
    return diffzilla::test::run(argc,argv,{
        {"pool_admission_cancel_and_lifetime",pool_admission_cancel_and_lifetime},
        {"native_proof_resource_failure_classification",native_proof_resource_failure_classification},
        {"job_error_text_replaces_invalid_utf8",job_error_text_replaces_invalid_utf8},
        {"publication_cancellation_and_reservation",publication_cancellation_and_reservation},
        {"publication_return_refuses_cancel",publication_return_refuses_cancel},
        {"pinned_export_scan_and_exact_reversal",pinned_export_scan_and_exact_reversal},
        {"scan_replay_keeps_a_later_gui_local_save",scan_replay_keeps_a_later_gui_local_save},
        {"scan_saves_a_legacy_targetless_relocation",scan_saves_a_legacy_targetless_relocation},
        {"limits_shutdown_restart_and_tamper",limits_shutdown_restart_and_tamper},
        {"shutdown_drains_and_result_exhaustion",shutdown_drains_and_result_exhaustion},
        {"sealed_reversal_current_after_fence",sealed_reversal_current_after_fence},
        {"retained_and_journal_limits",retained_and_journal_limits},
        {"unicode_reservations_and_page_bounds",unicode_reservations_and_page_bounds},
        {"final_journal_failure_is_not_success",final_journal_failure_is_not_success},
        {"rebuilt_suffix_capture_has_no_temporary_collision",rebuilt_suffix_capture_has_no_temporary_collision},
        {"redirected_private_cleanup_preserves_foreign_tree",redirected_private_cleanup_preserves_foreign_tree},
        {"diff_rows_capture_and_restart",diff_rows_capture_and_restart},
    });
}
