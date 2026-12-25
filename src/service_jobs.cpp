#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/service_jobs.hpp"
#include "rpc_codec.hpp"
#include "service_lease.hpp"
#include "diff_report_project.hpp"
#include "diffzilla/diff_unified.hpp"
#include "diffzilla/alignment.hpp"
#include "diffzilla/generated_role_review.hpp"
#include "diffzilla/literal_names.hpp"
#include "diffzilla/record_sizes.hpp"
#include "diffzilla/resource_export.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla {
namespace {
namespace fs = std::filesystem;
using rpc::Json;
std::mutex reservation_mutex, journal_mutex;
std::map<std::string,fs::path> reservations;
std::map<std::string,fs::path> active_journals;
// The version of the job journal files under the project's job state folder. A journal of another version is
// refused by path, not read.
constexpr std::uint64_t journal_version = 2;
[[noreturn]] void refuse(ServiceErrorCode code, std::string message) { throw ServiceError(code, "jobs: " + message); }
std::string utf8(const fs::path& p) { auto s = p.generic_u8string(); return {reinterpret_cast<const char*>(s.data()), s.size()}; }
fs::path native_path(std::string_view s) { return fs::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()),s.size())); }
bool terminal(JobState s) { return s != JobState::Queued && s != JobState::Running && s != JobState::Publishing; }
void page_valid(PageRequest p) { if (!p.limit || p.limit > catalog_page_limit) refuse(ServiceErrorCode::InvalidRequest, "invalid page limit"); }
bool digest(std::string_view s) { return s.size() == 64 && std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }); }
void unsigned_field(const Json& a, std::uint64_t maximum=UINT64_MAX) {
    if(!a.is_number_unsigned() || a.get<std::uint64_t>()>maximum) refuse(ServiceErrorCode::InvalidRequest,"invalid unsigned journal field");
}
Json parse(std::string_view bytes) {
    std::vector<std::set<std::string>> keys;
    return Json::parse(bytes, [&](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 64) refuse(ServiceErrorCode::InvalidRequest, "JSON nesting exceeds 64");
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        if (event == Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
            refuse(ServiceErrorCode::InvalidRequest, "duplicate JSON key");
        if (event == Json::parse_event_t::object_end) keys.pop_back();
        return true;
    });
}
Json row_json(const JobResultRow& row) {
    return std::visit([](const auto& v) -> Json {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, Diagnostic>) return Json::array({0, int(v.severity), v.code, v.entity_id, v.module_id, v.message});
        else if constexpr (std::is_same_v<T, ProjectReference>) {
            Json fields = Json::array({1, v.id, v.contribution_id, v.source.value, int(v.kind), v.target_id, v.addend,
                v.observed_target ? Json(v.observed_target->value) : Json(nullptr), int(v.state), v.provenance, v.file, v.line});
            if (v.observed_absolute_value) fields.push_back(*v.observed_absolute_value);
            if (!v.alias_id.empty()) {
                if (!v.observed_absolute_value) fields.push_back(nullptr);
                fields.push_back(v.alias_id);
            }
            return fields;
        }
        else if constexpr (std::is_same_v<T, ExportUnit>) {
            Json fields=Json::array({2,v.module_id,v.name,v.object_path,v.sha256,v.rebuilt_path,v.rebuilt_sha256,int(v.status),v.errors,v.warnings});
            if(!v.unit_id.empty() || !v.translation_unit.empty() || !v.source_view.empty()) {
                fields.push_back(v.unit_id);fields.push_back(v.translation_unit);fields.push_back(v.source_view);
            }
            return fields;
        }
        else if constexpr (std::is_same_v<T, JobArtifact>) return Json::array({3, v.kind, utf8(v.path), v.sha256, v.bytes});
        else return Json::array({5, v.kind, v.json});
    }, row);
}
JobResultRow read_row(const Json& a) {
    if (!a.is_array() || a.empty()) refuse(ServiceErrorCode::InvalidRequest, "invalid result row");
    unsigned_field(a.at(0),5);
    JobResultRow row;
    switch (a.at(0).get<int>()) {
    case 0: unsigned_field(a.at(1),1);
        row = Diagnostic{Severity(a.at(1).get<int>()), a.at(2), a.at(3), a.at(4), a.at(5)}; break;
    case 1: { unsigned_field(a.at(3),UINT32_MAX); unsigned_field(a.at(4),1); unsigned_field(a.at(8),2); unsigned_field(a.at(11));
        if(!a.at(6).is_number_integer() || (a.at(6).is_number_unsigned() && a.at(6).get<std::uint64_t>()>INT64_MAX)) refuse(ServiceErrorCode::InvalidRequest,"invalid reference addend");
        if(!a.at(7).is_null()) unsigned_field(a.at(7),UINT32_MAX);
        ProjectReference r{a.at(1), a.at(2), Rva{a.at(3).get<std::uint32_t>()}, RelocationKind(a.at(4).get<int>()), a.at(5), a.at(6)};
        if (!a.at(7).is_null()) r.observed_target = Rva{a.at(7).get<std::uint32_t>()};
        if (a.size() > 12 && !a.at(12).is_null()) { unsigned_field(a.at(12),UINT32_MAX); r.observed_absolute_value = a.at(12).get<std::uint32_t>(); }
        if (a.size() > 13) r.alias_id = a.at(13);
        r.state = ReferenceState(a.at(8).get<int>()); r.provenance = a.at(9); r.file = a.at(10); r.line = a.at(11); row = std::move(r); break; }
    case 2: { ExportUnit u; u.module_id = a.at(1); u.name = a.at(2); u.object_path = a.at(3); u.sha256 = a.at(4);
        unsigned_field(a.at(7),2); unsigned_field(a.at(8)); unsigned_field(a.at(9));
        u.rebuilt_path = a.at(5); u.rebuilt_sha256 = a.at(6); u.status = ExportStatus(a.at(7).get<int>()); u.errors = a.at(8); u.warnings = a.at(9);
        if(a.size()==13) { u.unit_id=a.at(10);u.translation_unit=a.at(11);u.source_view=a.at(12); }
        row = std::move(u); break; }
    case 3: unsigned_field(a.at(4)); row = JobArtifact{a.at(1), native_path(a.at(2).get<std::string>()), a.at(3), a.at(4)}; break;
    case 5: { JobDiffRow d{a.at(1), a.at(2)};
        if(d.kind!="diff_summary" && d.kind!="diff_unit" && d.kind!="diff_symbol" && d.kind!="diff_fixes") refuse(ServiceErrorCode::InvalidRequest,"invalid diff row kind");
        if(!parse(d.json).is_object()) refuse(ServiceErrorCode::InvalidRequest,"invalid diff row value");
        row = std::move(d); break; }
    default: refuse(ServiceErrorCode::InvalidRequest, "unknown result row");
    }
    if (row_json(row) != a) refuse(ServiceErrorCode::InvalidRequest, "invalid result row schema");
    return row;
}
Json scan_json(const ScanSummary& s) { return Json::array({s.contributions,s.instructions,s.added,s.unbound,s.updated,s.unchanged,s.withdrawn,s.differing,s.unproposed,s.skipped,s.unmapped,s.notes}); }
ScanSummary read_scan(const Json& a) {
    if(!a.is_array() || a.size()!=12) refuse(ServiceErrorCode::InvalidRequest,"invalid scan summary");
    for(std::size_t i=0;i<11;++i) unsigned_field(a.at(i));
    return {a.at(0),a.at(1),a.at(2),a.at(3),a.at(4),a.at(5),a.at(6),a.at(7),a.at(8),a.at(9),a.at(10),a.at(11).get<std::vector<std::string>>()};
}
bool within(const fs::path& root, const fs::path& path)
{
    auto item = path.begin();
    for (const auto& component : root) {
        if (item == path.end()) return false;
#ifdef _WIN32
        if (CompareStringOrdinal(component.c_str(), -1, item->c_str(), -1, TRUE) != CSTR_EQUAL) return false;
#else
        if (component != *item) return false;
#endif
        ++item;
    }
    return true;
}

struct PrivateStagingCleanup {
    const ServiceInput& input;
    fs::path path;
    ~PrivateStagingCleanup()
    {
        if (path.empty()) return;
        try {
            if (input.job_state_directory() != path.parent_path()) return;
            detail::service_no_link(path);
            std::error_code ignored;
            fs::remove_all(path, ignored);
        } catch (...) {
            // A redirected or inaccessible ancestor no longer proves ownership.
        }
    }
};
void check_output(const ServiceInput& in, const fs::path& output, bool new_path) {
    if (in.output_path(output) != output) refuse(ServiceErrorCode::InvalidPath, "output ancestry changed");
    auto root = in.snapshot().project().root;
    if (within(root, output)) {
        auto rel = output.lexically_relative(root);
        auto first = rel.empty() ? std::string{} : utf8(*rel.begin());
        if (first != ".local" && first != "out" && first != ".git") refuse(ServiceErrorCode::InvalidPath, "The output path overlaps the project mapping files");
    }
    // A configured output root may contain other mappings, including mappings
    // that have not been opened in this service session.
    for(auto ancestor=output.parent_path(); !ancestor.empty();) {
        if(fs::is_regular_file(ancestor/"project.toml") && fs::is_regular_file(ancestor/"sections.csv")) {
            auto relative=output.lexically_relative(ancestor); auto first=utf8(*relative.begin());
            if(first!=".local" && first!="out" && first!=".git") refuse(ServiceErrorCode::InvalidPath,"The output path overlaps another project's mapping folder");
        }
        auto parent=ancestor.parent_path(); if(parent==ancestor) break; ancestor=parent;
    }
    if (new_path && fs::exists(output)) refuse(ServiceErrorCode::InvalidPath, "output destination already exists");
}
// Invalid UTF-8 in error text is replaced before it can enter either JSON channel.
std::string clean_utf8(const std::string& s) { return Json::parse(Json(s).dump(-1, ' ', false, Json::error_handler_t::replace)).get<std::string>(); }
}

struct ServiceJobs::State {
    struct Job {
        JobInfo info;
        std::optional<ServiceInput> input;
        std::optional<ServiceScanResult> proposal;
        std::vector<JobResultRow> rows;
        std::stop_source stop;
        fs::path journal;
        std::string module;
        bool full_check = false;
        std::vector<std::pair<fs::path,std::string>> rebuilt_files;
        Json input_hashes=Json::array();
        std::optional<fs::path> rebuilt;
        ScanScope scope;
        ExportOptions export_options;
        std::string diff_symbol;
        std::size_t diff_row_limit = 0;
        std::optional<diff::DataViewOptions> diff_data_view;
        bool diff_fixes = false;
        bool proof = false, closed = false;
    };
    MappingService& service;
    ServiceJobOptions options;
    mutable std::mutex mutex;
    std::condition_variable ready;
    std::map<std::string,std::shared_ptr<Job>> jobs;
    std::deque<std::shared_ptr<Job>> queue;
    std::vector<std::thread> workers;
    bool stopping = false;
    std::string nonce;
    std::uint64_t next = 0;
    State(MappingService& s, ServiceJobOptions o) : service(s), options(std::move(o)) {
        auto& l = options.limits;
        if (!l.workers || l.workers > 64 || !l.queued || !l.retained || !l.result_rows || !l.result_bytes || !l.journal_bytes || !l.journal_entries_per_project)
            refuse(ServiceErrorCode::InvalidRequest, "job limits must be positive and workers at most 64");
        std::random_device random;
        nonce = sha256(std::to_string(random()) + std::to_string(random()) + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        try { for (std::size_t i=0;i<l.workers;++i) workers.emplace_back([this]{ worker(); }); }
        catch (...) { { std::lock_guard lock(mutex); stopping = true; } ready.notify_all(); for(auto& w: workers) w.join(); throw; }
    }
    ~State() {
        { std::lock_guard lock(mutex); stopping = true; for (auto& [id,j]:jobs) if (!terminal(j->info.state) && j->info.state != JobState::Publishing) { j->stop.request_stop(); j->info.cancel_requested = true; } }
        ready.notify_all(); for (auto& w:workers) w.join();
        std::lock_guard lock(reservation_mutex); for(const auto& [id,j]:jobs) { reservations.erase(id); active_journals.erase(id); }
    }
    void checkpoint(ServiceJobPoint p, const Job& j) { if (options.checkpoint) options.checkpoint(p,j.info.handle,j.info.kind); }
    std::shared_ptr<Job> lookup(JobHandle h) const {
        auto it=jobs.find(h.value); if(it==jobs.end() || it->second->closed) refuse(ServiceErrorCode::InvalidHandle,"This job is no longer available"); return it->second;
    }
    JobInfo info(const Job& j) const { auto result=j.info; result.can_cancel=!terminal(result.state) && result.state!=JobState::Publishing; return result; }
    Json record(const Job& j) const {
        Json rows=Json::array(); if(!j.closed) for(const auto& r:j.rows) rows.push_back(row_json(r));
        const auto& i=j.info;
        return {{"version",journal_version},{"id",i.handle.value},{"project",i.project_id},{"digest",i.input_digest},{"kind",int(i.kind)},
            {"state",int(i.state)},{"publication",int(i.publication)},{"output",i.output?Json(utf8(*i.output)):Json(nullptr)},
            {"progress",Json::array({i.progress.phase,i.progress.completed,i.progress.total?Json(*i.progress.total):Json(nullptr)})},
            {"cancel",i.cancel_requested},{"scan",i.scan?scan_json(*i.scan):Json(nullptr)},
            {"export",i.export_summary?Json::array({i.export_summary->export_id,i.export_summary->exported,i.export_summary->blocked,i.export_summary->empty}):Json(nullptr)},
            {"error_code",i.error_code},{"error",i.error},{"proof",j.proof},{"closed",j.closed},{"inputs",j.input_hashes},{"export_options",rpc::encode(j.export_options)},{"rows",std::move(rows)}};
    }
    void store(const Job& j) {
        std::lock_guard journal_lock(journal_mutex);
        auto bytes=record(j).dump(); auto dir=j.journal.parent_path();
        // Validate every ancestor even when the captured lease outlives its public handle.
        if(j.input && j.input->job_state_directory()!=dir) refuse(ServiceErrorCode::InvalidPath,"journal ancestry changed");
        fs::path current; for(const auto& part:dir) { current/=part; detail::service_no_link(current); }
        fs::create_directories(dir);
        if(bytes.size()>options.limits.journal_bytes) refuse(ServiceErrorCode::LimitExceeded,"journal byte limit reached");
        std::size_t count=0,total=bytes.size();
        for(const auto& f:fs::directory_iterator(dir)) { detail::service_no_link(f.path()); if(f.path().extension()!=".json") continue;
            ++count; if(f.path()!=j.journal) { auto size=f.file_size(); if(size>options.limits.journal_bytes-total) refuse(ServiceErrorCode::LimitExceeded,"journal byte limit reached"); total+=std::size_t(size); } }
        if(bytes.size()>options.limits.journal_bytes || total>options.limits.journal_bytes || count+std::size_t(!fs::exists(j.journal))>options.limits.journal_entries_per_project)
            refuse(ServiceErrorCode::LimitExceeded,"journal capacity exhausted");
        detail::service_write_file(j.journal,bytes);
    }
    void add(Job& j, JobResultRow row) {
        auto bytes=row_json(row).dump().size();
        if(j.rows.size()>=options.limits.result_rows || bytes>options.limits.result_bytes-j.info.result_bytes) refuse(ServiceErrorCode::LimitExceeded,"result capacity exhausted");
        j.rows.push_back(std::move(row)); j.info.result_rows=j.rows.size(); j.info.result_bytes+=bytes;
    }
    void add_batch(Job& j, std::vector<JobResultRow> rows) {
        std::size_t bytes=0;
        if(rows.size()>options.limits.result_rows-j.rows.size()) refuse(ServiceErrorCode::LimitExceeded,"result row capacity exhausted");
        for(const auto& r:rows) { auto size=row_json(r).dump().size();
            if(size>options.limits.result_bytes-j.info.result_bytes-bytes) refuse(ServiceErrorCode::LimitExceeded,"result byte capacity exhausted"); bytes+=size; }
        j.rows.reserve(j.rows.size()+rows.size());
        for(auto& r:rows) j.rows.push_back(std::move(r));
        j.info.result_rows=j.rows.size(); j.info.result_bytes+=bytes;
    }
    void load(const ServiceInput& in) {
        std::lock_guard journal_lock(journal_mutex);
        try {
        auto dir=in.job_state_directory(); if(!fs::exists(dir)) return;
        std::size_t count=0,total=0;
        for(const auto& file:fs::directory_iterator(dir)) {
            detail::service_no_link(file.path()); if(file.path().extension()!=".json") continue;
            if(++count>options.limits.journal_entries_per_project) refuse(ServiceErrorCode::LimitExceeded,"journal entry limit exceeded");
            auto bytes=detail::service_read_file(file.path(),options.limits.journal_bytes-total); total+=bytes.size();
            auto a=parse(bytes);
            if(!a.is_object() || !a.contains("version")) refuse(ServiceErrorCode::InvalidRequest,"invalid journal schema");
            unsigned_field(a.at("version"));
            if(a.at("version").get<std::uint64_t>()!=journal_version)
                refuse(ServiceErrorCode::InvalidRequest,"The job journal "+utf8(file.path())
                    +" was written in another journal version and cannot be read; the file can be deleted");
            auto id=a.at("id").get<std::string>();
            unsigned_field(a.at("kind"),6); unsigned_field(a.at("state"),7); unsigned_field(a.at("publication"),4);
            if(!digest(id) || utf8(file.path().filename())!=id+".json" || a.at("project")!=in.info().project_id || !digest(a.at("digest").get<std::string>()))
                refuse(ServiceErrorCode::InvalidRequest,"invalid journal identity");
            if(auto existing=jobs.find(id); existing!=jobs.end()) {
                if(existing->second->journal!=file.path()) refuse(ServiceErrorCode::Conflict,"journal job identity collision");
                continue;
            }
            { std::lock_guard reservation_lock(reservation_mutex);
                if(auto active=active_journals.find(id);active!=active_journals.end()) {
                    if(active->second!=file.path()) refuse(ServiceErrorCode::Conflict,"active job identity collision");
                    continue; // Another live manager owns this worker; it is not a restart.
                }
            }
            auto j=std::make_shared<Job>(); j->journal=file.path(); j->input=in;
            if(a.contains("export_options")) j->export_options=rpc::decode_export_options(a.at("export_options"));
            auto& i=j->info; i.handle={id}; i.project_id=a.at("project"); i.input_digest=a.at("digest");
            int kind=a.at("kind"), state=a.at("state"), publication=a.at("publication");
            if(kind<0 || kind>6 || kind==4 || state<0 || state>7 || publication<0 || publication>4) refuse(ServiceErrorCode::InvalidRequest,"invalid journal enum");
            i.kind=JobKind(kind); i.state=JobState(state); i.publication=JobPublication(publication);
            if(!a.at("output").is_null()) { i.output=native_path(a.at("output").get<std::string>()); check_output(in,*i.output,false); }
            auto p=a.at("progress"); if(!p.is_array() || p.size()!=3) refuse(ServiceErrorCode::InvalidRequest,"invalid progress schema");
            unsigned_field(p.at(1)); if(!p.at(2).is_null()) unsigned_field(p.at(2));
            i.progress.phase=p.at(0); i.progress.completed=p.at(1); if(!p.at(2).is_null()) i.progress.total=p.at(2).get<std::size_t>();
            i.cancel_requested=a.at("cancel"); if(!a.at("scan").is_null()) i.scan=read_scan(a.at("scan"));
            if(!a.at("export").is_null()) { auto e=a.at("export");
                if(!e.is_array() || e.size()!=4) refuse(ServiceErrorCode::InvalidRequest,"invalid export summary");
                for(std::size_t n=1;n<4;++n) unsigned_field(e.at(n));
                ExportSummary s; s.export_id=e.at(0); s.exported=e.at(1); s.blocked=e.at(2); s.empty=e.at(3); i.export_summary=s; }
            i.error_code=a.at("error_code"); i.error=a.at("error"); j->proof=a.at("proof"); j->closed=a.at("closed");
            if(!a.at("inputs").is_array() || a.at("inputs").size()>options.limits.result_rows) refuse(ServiceErrorCode::InvalidRequest,"invalid input hashes");
            for(const auto& hash:a.at("inputs")) {
                if(!hash.is_array() || hash.size()!=3 || !hash.at(0).is_string() || !hash.at(1).is_string() || !digest(hash.at(1).get<std::string>())
                    || !hash.at(2).is_number_unsigned() || hash.at(2).get<std::uint64_t>()>64*1024*1024) refuse(ServiceErrorCode::InvalidRequest,"invalid pinned input hash");
            }
            j->input_hashes=a.at("inputs");
            for(const auto& r:a.at("rows")) add(*j,read_row(r));
            if(record(*j)!=a) refuse(ServiceErrorCode::InvalidRequest,"invalid journal schema");
            if(j->closed) continue;
            if(jobs.size()>=options.limits.retained) refuse(ServiceErrorCode::LimitExceeded,"The service has reached its stored job limit");
            if(i.state==JobState::Publishing) { i.state=JobState::ArtifactUnknown; i.publication=JobPublication::Unknown; i.error_code="publication_unknown"; }
            else if(i.state==JobState::Running || i.state==JobState::Queued) { i.state=JobState::Interrupted; i.error_code="interrupted"; }
            else if(i.state==JobState::Succeeded && i.output) {
                bool valid=j->proof; std::size_t artifacts=0; std::set<fs::path> recorded;
                try { for(const auto& r:j->rows) if(auto art=std::get_if<JobArtifact>(&r)) {
                    ++artifacts; if(!within(*i.output,art->path) || in.output_path(art->path)!=art->path || !digest(art->sha256)) { valid=false; break; }
                    if(!recorded.insert(art->path).second) { valid=false; break; }
                    auto b=detail::service_read_file(art->path,128*1024*1024);
                    if(b.size()!=art->bytes || sha256(b)!=art->sha256) { valid=false; break; }
                }
                if(valid) { std::size_t entries=0;
                    for(fs::recursive_directory_iterator it(*i.output),end;it!=end;++it) {
                        if(++entries>options.limits.result_rows*2) { valid=false; break; }
                        detail::service_no_link(it->path());
                        if(it->is_regular_file() && !recorded.contains(it->path())) { valid=false; break; }
                    }
                }
                } catch(...) { valid=false; }
                if(!valid || !artifacts) { i.state=JobState::ArtifactUnknown; i.publication=JobPublication::Unknown; i.error_code="artifact_unverified"; }
            }
            jobs.emplace(id,j);
        }
        } catch(const Json::exception& error) { refuse(ServiceErrorCode::InvalidRequest,"invalid job journal: "+std::string(error.what())); }
    }
    std::shared_ptr<Job> make(ServiceInput in, JobKind kind, std::optional<fs::path> output={}) {
        auto j=std::make_shared<Job>(); j->input=std::move(in); auto s=j->input->info();
        j->info.handle={sha256(nonce+":"+std::to_string(next++))}; j->info.kind=kind; j->info.project_id=s.project_id; j->info.input_digest=s.digest;
        j->journal=j->input->job_state_directory()/(j->info.handle.value+".json");
        if(output) { j->info.output=j->input->output_path(*output); check_output(*j->input,*j->info.output,true); j->info.publication=JobPublication::Reserved; }
        return j;
    }
    JobInfo submit(std::shared_ptr<Job> j) {
        load(*j->input);
        if(stopping || queue.size()>=options.limits.queued || jobs.size()>=options.limits.retained) refuse(ServiceErrorCode::LimitExceeded,"job admission capacity exhausted");
        if(fs::exists(j->journal)) refuse(ServiceErrorCode::Conflict,"job identity collision");
        {
            std::lock_guard reservation_lock(reservation_mutex);
            if(j->info.output) {
                for(const auto& [id,path]:reservations) if(within(path,*j->info.output) || within(*j->info.output,path)) refuse(ServiceErrorCode::ProjectBusy,"output is reserved by another job");
                reservations.emplace(j->info.handle.value,*j->info.output);
            }
            active_journals.emplace(j->info.handle.value,j->journal);
        }
        try { store(*j); jobs.emplace(j->info.handle.value,j); queue.push_back(j); }
        catch(...) { jobs.erase(j->info.handle.value); std::lock_guard reservation_lock(reservation_mutex); reservations.erase(j->info.handle.value); active_journals.erase(j->info.handle.value); throw; }
        ready.notify_one(); return info(*j);
    }
    std::vector<JobResultRow> artifacts(Job& j) {
        std::vector<JobResultRow> rows;
        for(fs::recursive_directory_iterator it(*j.info.output),end;it!=end;++it) {
            detail::service_no_link(it->path()); j.input->output_path(it->path());
            if(!it->is_regular_file()) continue;
            auto bytes=detail::service_read_file(it->path(),128*1024*1024);
            if(rows.size()>=options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"artifact row capacity exhausted");
            rows.emplace_back(JobArtifact{"file",it->path(),sha256(bytes),bytes.size()});
        }
        return rows;
    }
    void run(const std::shared_ptr<Job>& j) {
        NativeTaskControl control;
        control.stop_token=j->stop.get_token();
        control.progress=[&](const NativeTaskProgress& p) { std::lock_guard lock(mutex); j->info.progress={std::string(p.phase),p.completed,p.total}; };
        control.publishing=[&] {
            checkpoint(ServiceJobPoint::BeforePublish,*j);
            std::lock_guard lock(mutex);
            if(j->stop.stop_requested()) throw TaskCancelled{};
            check_output(*j->input,*j->info.output,true);
            j->info.state=JobState::Publishing; j->info.publication=JobPublication::Publishing;
            try { store(*j); }
            catch(...) {
                j->info.state=JobState::Running; j->info.publication=JobPublication::Reserved;
                throw;
            }
        };
        checkpoint(ServiceJobPoint::BeforeRun,*j); detail::task_checkpoint(&control);
        const auto& in=*j->input;
        std::vector<JobResultRow> rows;
        std::optional<ServiceScanResult> proposal;
        std::optional<ExportSummary> summary;
        if(j->info.kind==JobKind::Scan) {
            proposal=in.scan(j->scope,&control);
            for(const auto& r:proposal->proposed().references) rows.emplace_back(r);
        } else if(j->info.kind==JobKind::Check) {
            std::optional<FullStorageReproof> full;
            if(j->full_check) full.emplace();
            for(auto& d:check_project(in.snapshot().project(),j->module,in.image().get(),&control)) rows.emplace_back(std::move(d));
        } else if(j->info.kind==JobKind::Export) {
            auto image=in.image(); if(!image) refuse(ServiceErrorCode::InvalidRequest,"export requires an attached verified image");
            auto staging=in.job_state_directory()/(j->info.handle.value+".rebuilt");
            PrivateStagingCleanup cleanup{in, {}};
            std::optional<fs::path> rebuilt;
            if(j->rebuilt) {
                if(!fs::create_directory(staging)) refuse(ServiceErrorCode::InvalidPath,"private export staging collision");
                cleanup.path=staging;
                for(const auto& [relative,bytes]:j->rebuilt_files) {
                    auto path=staging/relative;
                    detail::service_no_link(path.parent_path());
                    fs::create_directories(path.parent_path());
                    detail::service_write_new_file(path,bytes);
                }
                rebuilt=j->module.empty()?staging:staging/"module.obj";
            }
            const ExportAdmission admission = [&](const ExportSummary& prepared, const fs::path& private_package) {
                std::size_t count = j->rows.size(), bytes = j->info.result_bytes;
                const auto admit = [&](const JobResultRow& row) {
                    if (count >= options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"export result row capacity exhausted before publication");
                    const auto encoded = row_json(row).dump().size();
                    if (encoded > options.limits.result_bytes-bytes) refuse(ServiceErrorCode::LimitExceeded,"export result byte capacity exhausted before publication");
                    ++count; bytes += encoded;
                };
                for (const auto& unit : prepared.units) {
                    for (const auto& d : unit.diagnostics) admit(d);
                    auto compact = unit; compact.diagnostics.clear(); admit(compact);
                }
                for (fs::recursive_directory_iterator it(private_package), end; it != end; ++it) {
                    detail::task_checkpoint(&control);
                    detail::service_no_link(it->path());
                    if (!it->is_regular_file()) continue;
                    const auto relative = it->path().lexically_relative(private_package);
                    admit(JobArtifact{"file",*j->info.output/relative,std::string(64,'0'),it->file_size()});
                }
                // A fixed reserve covers the terminal state, export identity and progress.
                // Row JSON and per-array punctuation are charged before retention.
                std::size_t base_bytes;
                { std::lock_guard lock(mutex); base_bytes = record(*j).dump().size(); }
                if (bytes > options.limits.journal_bytes || base_bytes+count+2048 > options.limits.journal_bytes-bytes)
                    refuse(ServiceErrorCode::LimitExceeded,"export journal capacity exhausted before publication");
                const auto future = base_bytes+bytes+count+2048;
                std::lock_guard journal_lock(journal_mutex);
                std::size_t total = future;
                for (const auto& file : fs::directory_iterator(j->journal.parent_path())) {
                    detail::service_no_link(file.path());
                    if (file.path().extension() != ".json" || file.path() == j->journal) continue;
                    const auto size = file.file_size();
                    if (size > options.limits.journal_bytes-total)
                        refuse(ServiceErrorCode::LimitExceeded,"export project journal capacity exhausted before publication");
                    total += std::size_t(size);
                }
            };
            summary=j->module.empty()?export_project(in.snapshot(),*image,*j->info.output,rebuilt,&control,j->export_options,admission)
                :export_module(in.snapshot(),*image,j->module,*j->info.output,rebuilt,&control,j->export_options,admission);
            for(auto& unit:summary->units) { for(auto& d:unit.diagnostics) rows.emplace_back(std::move(d)); std::vector<Diagnostic>{}.swap(unit.diagnostics); rows.emplace_back(std::move(unit)); }
            std::vector<ExportUnit>{}.swap(summary->units);
        } else if(j->info.kind==JobKind::Diff) {
            auto image=in.image(); if(!image) refuse(ServiceErrorCode::InvalidRequest,"diff requires an attached verified image");
            // Rebuilt objects come only from the captured bytes, staged privately.
            auto staging=in.job_state_directory()/(j->info.handle.value+".rebuilt");
            if(!fs::create_directory(staging)) refuse(ServiceErrorCode::InvalidPath,"private diff staging collision");
            PrivateStagingCleanup cleanup{in, staging};
            for(const auto& [relative,bytes]:j->rebuilt_files) {
                auto path=staging/relative;
                detail::service_no_link(path.parent_path());
                fs::create_directories(path.parent_path());
                detail::service_write_new_file(path,bytes);
            }
            diff::ProjectReportOptions report_options;
            if(!j->module.empty()) report_options.unit=j->module;
            report_options.rebuilt_root=staging;
            report_options.row_limit=j->diff_row_limit;
            if(j->diff_data_view) { report_options.data_view_symbol=j->diff_symbol; report_options.data_view=*j->diff_data_view; }
            const auto view=ProjectReadView::retain(ProjectRevision(in.snapshot()));
            const auto report=diff::project_report(view,*image,std::move(report_options),&control);
            auto document=parse(report.json);
            const auto add_row=[&](std::string kind,const Json& value) {
                if(rows.size()>=options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"diff result row capacity exhausted");
                rows.emplace_back(JobDiffRow{std::move(kind),value.dump()});
            };
            Json totals=document; totals.erase("units"); totals.erase("symbols");
            add_row("diff_summary",totals);
            for(const auto& unit:document.at("units")) add_row("diff_unit",unit);
            // The selected symbol's rows also come as a unified diff, ready to paste.
            const auto unified=[](const Json& symbol) {
                std::vector<diff::Row> rows;
                for(const auto& value:symbol.at("rows")) {
                    const auto line=[](const Json& side) -> std::optional<diff::Line> {
                        if(side.is_null()) return std::nullopt;
                        diff::Line out; out.offset=side.at("offset").get<std::uint32_t>();
                        out.tokens.push_back({side.at("text").get<std::string>()});
                        return out;
                    };
                    diff::Row row{line(value.at("target")),line(value.at("base")),
                        static_cast<diff::Change>(value.at("change").get<int>())};
                    if(const auto masked=value.find("masked_change"); masked!=value.end() && !masked->is_null())
                        row.masked_change=static_cast<diff::Change>(masked->get<int>());
                    row.note=value.value("note",std::string{});
                    rows.push_back(std::move(row));
                }
                diff::UnifiedDiffOptions options;
                const auto target="original/"+symbol.value("name",std::string("target"));
                const auto base="rebuilt/"+symbol.value("base_name",std::string("rebuilt"));
                options.target_label=target; options.base_label=base;
                options.row_count=symbol.value("row_count",std::size_t{0});
                return diff::unified_diff(rows,options);
            };
            for(auto& symbol:document.at("symbols"))
                if(j->diff_symbol.empty() || symbol.value("symbol_id",std::string{})==j->diff_symbol) {
                    if(!j->diff_symbol.empty() && symbol.contains("rows")) symbol["unified"]=unified(symbol);
                    add_row("diff_symbol",symbol);
                }
            if(j->diff_fixes) {
                // The same reviews as the fix commands' previews, scoped to the unit's
                // module and filtered to the symbol. Nothing is applied here.
                const auto& project=in.snapshot().project();
                std::string module_id=j->module;
                for(const auto& u:project.comparison_units) if(u.id==j->module) module_id=u.module_id;
                StableId contribution;
                for(const auto& s:view.symbols()) if(s.id==j->diff_symbol) contribution=s.contribution_id;
                Json fixes=Json::array();
                const auto fix=[&](std::string_view kind,std::string_view status,std::string_view safety,bool bulk_safe,
                                   std::string_view command,Json proposal) {
                    proposal.update({{"kind",kind},{"status",status},{"safety",safety},{"bulk_safe",bulk_safe},{"command",command}});
                    fixes.push_back(std::move(proposal));
                };
                const auto size=[](const std::optional<std::uint64_t>& v){ return v?Json(*v):Json(nullptr); };
                const auto alignment=[](const std::optional<std::uint32_t>& v){ return v?Json(*v):Json(nullptr); };
                Json unavailable=Json::array();
                // A review that cannot run for this project is reported, not fatal.
                const auto review=[&](std::string_view kind,const auto& run) {
                    try { run(); } catch(const ValidationError& e) { unavailable.push_back({{"kind",kind},{"reason",e.what()}}); }
                };
                Listing listing(view,&*image);
                review("record-size",[&]{ for(const auto& r:review_record_sizes(view,*image,listing,module_id,&control).records)
                    if(r.symbol==j->diff_symbol)
                        fix("record-size",record_size_status(r.status),"verified",true,"record-sizes",
                            {{"size",r.size},{"mapped",size(r.mapped)},{"reason",r.reason}}); });
                review("literal-name",[&]{ for(const auto& r:review_literal_names(project,*image,module_id,&control).literals)
                    if(r.symbol==j->diff_symbol)
                        fix("literal-name",literal_name_status(r.status),"verified",true,"literal-names",
                            {{"before",r.before},{"after",r.after},{"reason",r.reason}}); });
                review("generated-role",[&]{ for(const auto& r:review_generated_roles(project,module_id,&control).symbols)
                    if(r.symbol==j->diff_symbol)
                        fix("generated-role",generated_role_status(r.status),"suggested",false,"generated-roles",
                            {{"role",generated_role_name(r.role)},{"owner_id",r.owner.empty()?Json(nullptr):Json(r.owner)},{"reason",r.reason}}); });
                if(!contribution.empty()) review("alignment",[&]{
                    for(const auto& r:review_alignment(project,*image,&staging,module_id,&control).contributions)
                        if(r.contribution==contribution)
                            fix("alignment",alignment_status(r.status),r.rebuilt?"suggested":"heuristic",false,"align",
                                {{"contribution_id",r.contribution},{"lower",r.lower},{"upper",r.upper},{"gap",r.gap},
                                 {"gap_kind",r.gap_kind},{"mapped",alignment(r.mapped)},{"rebuilt",alignment(r.rebuilt)},
                                 {"proposed",alignment(r.proposed)}}); });
                add_row("diff_fixes",Json{{"symbol_id",j->diff_symbol},{"module_id",module_id},{"fixes",std::move(fixes)},
                                          {"unavailable",std::move(unavailable)}});
            }
        } else if(j->info.kind==JobKind::Repack) save_project_new(in.snapshot().project(),*j->info.output,true,&control);
        else if(j->info.kind==JobKind::ExportResources) {
            // The same .res the GUI and export-resources write, with its proposal report beside it.
            auto image=in.image(); if(!image) refuse(ServiceErrorCode::InvalidRequest,"resource export requires an attached verified image");
            const auto layout=inspect_pe_resources(*image,{},&control);
            const auto prepared=prepare_resource_export(*image,layout,{},&control);
            auto staging=in.job_state_directory()/(j->info.handle.value+".resources");
            if(!fs::create_directory(staging)) refuse(ServiceErrorCode::InvalidPath,"private resource staging collision");
            PrivateStagingCleanup cleanup{in, staging};
            auto package=staging/"package"; fs::create_directory(package);
            detail::service_write_file(package/"resources.res",
                std::string_view(reinterpret_cast<const char*>(prepared.bytes.data()),prepared.bytes.size()));
            detail::service_write_file(package/"resource-export.json",prepared.report+"\n");
            detail::task_publishing(&control); fs::rename(package,*j->info.output);
        }
        // Native calls have returned publication ownership. No cancellation check follows.
        if(j->info.output) {
            { std::lock_guard lock(mutex); j->proof=true; j->info.publication=JobPublication::Published; }
            auto files=artifacts(*j); for(auto& r:files) rows.push_back(std::move(r));
            { std::lock_guard lock(mutex);
                add_batch(*j,std::move(rows)); rows.clear(); store(*j); }
            checkpoint(ServiceJobPoint::AfterPublish,*j);
        } else detail::task_checkpoint(&control);
        { std::lock_guard lock(mutex);
            if(!j->info.output && j->stop.stop_requested()) throw TaskCancelled{};
            add_batch(*j,std::move(rows));
            if(proposal) { j->info.scan=proposal->summary(); j->proposal=std::move(proposal); j->info.scan_applicable=true; }
            j->info.export_summary=std::move(summary); j->info.state=JobState::Succeeded;
            try { store(*j); }
            catch(...) {
                j->info.state=j->info.output?JobState::Publishing:JobState::Running;
                j->info.error_code="outcome_store_failed";
                throw;
            }
            std::lock_guard reservation_lock(reservation_mutex); reservations.erase(j->info.handle.value); active_journals.erase(j->info.handle.value);
        }
        checkpoint(ServiceJobPoint::OutcomeStored,*j);
    }
    void worker() {
        for(;;) {
            std::shared_ptr<Job> j;
            { std::unique_lock lock(mutex); ready.wait(lock,[&]{return stopping || !queue.empty();}); if(queue.empty()) return;
                j=queue.front(); queue.pop_front(); if(j->info.state==JobState::Cancelled) continue;
                j->info.state=JobState::Running;
            }
            try { { std::lock_guard lock(mutex); store(*j); } run(j); }
            catch(const std::exception& e) {
                std::lock_guard lock(mutex);
                if(j->info.state!=JobState::Succeeded) {
                    j->info.scan_applicable=false;
                    j->info.error=clean_utf8(e.what());
                    if(j->info.state==JobState::Publishing || j->proof) { j->info.state=JobState::ArtifactUnknown; j->info.publication=JobPublication::Unknown; j->info.error_code="publication_unknown"; }
                    else if(dynamic_cast<const TaskCancelled*>(&e)) { j->info.state=JobState::Cancelled; j->info.error_code="cancelled"; }
                    else {
                        j->info.state=JobState::Failed;
                        if(j->info.error_code.empty()) {
                            const auto* service_error = dynamic_cast<const ServiceError*>(&e);
                            j->info.error_code = dynamic_cast<const ExportLimitError*>(&e)
                                || (service_error && service_error->code() == ServiceErrorCode::LimitExceeded)
                                ? "limit_exceeded" : "job_failed";
                        }
                    }
                    try { store(*j); } catch(const std::exception& storage) { j->info.error+="; journal: "+clean_utf8(storage.what()); }
                }
                std::lock_guard reservation_lock(reservation_mutex); reservations.erase(j->info.handle.value); active_journals.erase(j->info.handle.value);
            }
            { std::lock_guard reservation_lock(reservation_mutex); reservations.erase(j->info.handle.value); active_journals.erase(j->info.handle.value); }
            j->rebuilt_files.clear();
        }
    }
};

ServiceJobs::ServiceJobs(MappingService& service, ServiceJobOptions options) : state_(std::make_unique<State>(service,std::move(options))) {}
ServiceJobs::~ServiceJobs()=default;
JobInfo ServiceJobs::start_scan(SnapshotHandle snapshot,const ScanScope& scope) {
    auto in=state_->service.capture_input(snapshot); if(!in.image()) refuse(ServiceErrorCode::InvalidRequest,"scan requires an image");
    std::lock_guard lock(state_->mutex); auto j=state_->make(std::move(in),JobKind::Scan); j->scope=scope; return state_->submit(j);
}
JobInfo ServiceJobs::start_check(SnapshotHandle snapshot,std::string module,bool full) {
    auto in=state_->service.capture_input(snapshot); if(!module.empty()) (void)resolve_module(in.snapshot().project(),module);
    std::lock_guard lock(state_->mutex); auto j=state_->make(std::move(in),JobKind::Check); j->module=std::move(module); j->full_check=full;
    return state_->submit(j);
}
JobInfo ServiceJobs::start_export(SnapshotHandle snapshot,const fs::path& output,std::string module,const std::optional<fs::path>& rebuilt,const ExportOptions& options) {
    auto in=state_->service.capture_input(snapshot);
    const auto legacy=undecided_relocations(in.snapshot().project());
    if(legacy.total()) refuse(ServiceErrorCode::InvalidRequest,relocation_conversion_required_message(legacy)); if(!in.image()) refuse(ServiceErrorCode::InvalidRequest,"export requires an image");
    if(!module.empty()) (void)resolve_module(in.snapshot().project(),module);
    const auto units=select_comparison_units(in.snapshot().project(),module,options);
    if(rebuilt && !module.empty() && units.size()!=1) refuse(ServiceErrorCode::InvalidRequest,"Select one comparison unit for one rebuilt object");
    // Even empty units produce one result row; reject impossible result sets before reserving a destination.
    if(units.size()>state_->options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"comparison unit result limit exceeded");
    auto checked=rebuilt?std::optional<fs::path>(in.object_path(*rebuilt)):std::nullopt;
    std::vector<std::pair<fs::path,std::string>> files;
    if(checked) {
        std::size_t total=0;
        auto capture=[&](const fs::path& path,const fs::path& relative) {
            if(relative.empty() || relative.is_absolute()) refuse(ServiceErrorCode::InvalidPath,"invalid rebuilt relative path");
            for(const auto& part:relative) if(part=="..") refuse(ServiceErrorCode::InvalidPath,"rebuilt path contains parent traversal");
            auto safe=in.object_path(path); if(!fs::is_regular_file(safe)) refuse(ServiceErrorCode::InvalidPath,"rebuilt object must be a regular file");
            auto bytes=detail::service_read_file(safe,64*1024*1024-total); total+=bytes.size();
            if(files.size()>=state_->options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"rebuilt input file limit exceeded");
            files.emplace_back(relative,std::move(bytes));
        };
        if(!module.empty()) capture(*checked,"module.obj");
        else { if(!fs::is_directory(*checked)) refuse(ServiceErrorCode::InvalidPath,"rebuilt all-module input must be a directory");
            for(const auto& u:units) { auto path=*checked/native_path(u.object_path); if(fs::exists(path)) capture(path,native_path(u.object_path)); } }
    }
    std::lock_guard lock(state_->mutex); auto j=state_->make(std::move(in),JobKind::Export,output); j->module=std::move(module); j->rebuilt=checked; j->export_options=options;
    for(const auto& [relative,bytes]:files) j->input_hashes.push_back(Json::array({utf8(relative),sha256(bytes),bytes.size()}));
    j->rebuilt_files=std::move(files); return state_->submit(j);
}
JobInfo ServiceJobs::start_diff(SnapshotHandle snapshot,const DiffRequest& request) {
    const auto& unit=request.unit_id; const auto& rebuilt=request.rebuilt;
    if(request.row_limit>4096) refuse(ServiceErrorCode::LimitExceeded,"diff row limit exceeds 4096");
    if(!request.symbol_id.empty() && unit.empty()) refuse(ServiceErrorCode::InvalidRequest,"diff symbol_id requires unit_id");
    std::optional<diff::DataViewOptions> view;
    if(!request.data_mode.empty() || !request.string_encoding.empty() || request.word_size!=4) {
        if(request.symbol_id.empty()) refuse(ServiceErrorCode::InvalidRequest,"diff data view requires symbol_id");
        if(!request.row_limit) refuse(ServiceErrorCode::InvalidRequest,"diff data view requires a positive row_limit");
        view.emplace();
        const auto mode=diff::data_view_mode(request.data_mode.empty()?"hex":request.data_mode);
        const auto encoding=diff::string_encoding(request.string_encoding.empty()?"ascii":request.string_encoding);
        if(!mode || !encoding) refuse(ServiceErrorCode::InvalidRequest,"unknown diff data view mode or encoding");
        if(request.word_size!=1 && request.word_size!=2 && request.word_size!=4)
            refuse(ServiceErrorCode::InvalidRequest,"diff data view word size must be 1, 2 or 4");
        view->mode=*mode; view->encoding=*encoding; view->word_size=static_cast<std::uint8_t>(request.word_size);
        view->row_limit=request.row_limit;
    }
    if(request.fixes && request.symbol_id.empty()) refuse(ServiceErrorCode::InvalidRequest,"diff fixes require symbol_id");
    auto in=state_->service.capture_input(snapshot); if(!in.image()) refuse(ServiceErrorCode::InvalidRequest,"diff requires an image");
    const auto& project=in.snapshot().project();
    if(!unit.empty() && std::ranges::none_of(project.comparison_units,[&](const auto& u){return u.id==unit;})
        && std::ranges::none_of(project.modules,[&](const auto& m){return m.id==unit;}))
        refuse(ServiceErrorCode::InvalidRequest,"diff unit not found");
    auto checked=rebuilt?std::optional<fs::path>(in.object_path(*rebuilt)):std::nullopt;
    std::vector<std::pair<fs::path,std::string>> files;
    if(checked) {
        if(!fs::is_directory(*checked)) refuse(ServiceErrorCode::InvalidPath,"rebuilt diff input must be a directory");
        std::size_t total=0;
        for(const auto& u:select_comparison_units(project,{},{})) {
            if(!unit.empty() && u.id!=unit && u.module_id!=unit) continue;
            const auto relative=native_path(u.object_path);
            if(relative.empty() || relative.is_absolute()) refuse(ServiceErrorCode::InvalidPath,"invalid rebuilt relative path");
            for(const auto& part:relative) if(part=="..") refuse(ServiceErrorCode::InvalidPath,"rebuilt path contains parent traversal");
            auto path=*checked/relative; if(!fs::exists(path)) continue;
            auto safe=in.object_path(path); if(!fs::is_regular_file(safe)) refuse(ServiceErrorCode::InvalidPath,"rebuilt object must be a regular file");
            auto bytes=detail::service_read_file(safe,64*1024*1024-total); total+=bytes.size();
            if(files.size()>=state_->options.limits.result_rows) refuse(ServiceErrorCode::LimitExceeded,"rebuilt input file limit exceeded");
            files.emplace_back(relative,std::move(bytes));
        }
    }
    std::lock_guard lock(state_->mutex); auto j=state_->make(std::move(in),JobKind::Diff); j->module=unit; j->rebuilt=checked;
    j->diff_symbol=request.symbol_id; j->diff_row_limit=request.row_limit; j->diff_data_view=view; j->diff_fixes=request.fixes;
    for(const auto& [relative,bytes]:files) j->input_hashes.push_back(Json::array({utf8(relative),sha256(bytes),bytes.size()}));
    j->rebuilt_files=std::move(files); return state_->submit(j);
}
JobInfo ServiceJobs::start_export_resources(SnapshotHandle snapshot,const fs::path& output) {
    auto in=state_->service.capture_input(snapshot);
    const auto legacy=undecided_relocations(in.snapshot().project());
    if(legacy.total()) refuse(ServiceErrorCode::InvalidRequest,relocation_conversion_required_message(legacy)); if(!in.image()) refuse(ServiceErrorCode::InvalidRequest,"resource export requires an image");
    std::lock_guard lock(state_->mutex); return state_->submit(state_->make(std::move(in),JobKind::ExportResources,output));
}
JobInfo ServiceJobs::start_repack(SnapshotHandle snapshot,const fs::path& output) {
    auto in=state_->service.capture_input(snapshot);
    const auto legacy=undecided_relocations(in.snapshot().project());
    if(legacy.total()) refuse(ServiceErrorCode::InvalidRequest,relocation_conversion_required_message(legacy)); std::lock_guard lock(state_->mutex); return state_->submit(state_->make(std::move(in),JobKind::Repack,output));
}
JobInfo ServiceJobs::status(JobHandle h) const { std::lock_guard lock(state_->mutex); return state_->info(*state_->lookup(h)); }
JobPage ServiceJobs::results(JobHandle h,PageRequest page) const {
    page_valid(page); std::lock_guard lock(state_->mutex); auto j=state_->lookup(h); JobPage result{state_->info(*j),j->rows.size(),page.offset,{},{}};
    if(page.offset>result.total) refuse(ServiceErrorCode::InvalidRequest,"page offset exceeds stored results");
    auto end=page.offset+std::min(page.limit,result.total-page.offset);
    for(auto i=page.offset;i<end;++i) result.entries.push_back(j->rows[i]); if(end<result.total) result.next_offset=end; return result;
}
JobInfoPage ServiceJobs::list(ProjectHandle project,PageRequest page) {
    page_valid(page); auto in=state_->service.capture_input(project); std::lock_guard lock(state_->mutex); state_->load(in);
    std::vector<JobInfo> entries; for(const auto& [id,j]:state_->jobs) if(!j->closed && j->info.project_id==in.info().project_id && j->journal.parent_path()==in.job_state_directory()) entries.push_back(state_->info(*j));
    JobInfoPage result{entries.size(),page.offset,{},{}};
    if(page.offset>result.total) refuse(ServiceErrorCode::InvalidRequest,"The page offset is past the end of the job list");
    auto end=page.offset+std::min(page.limit,result.total-page.offset);
    for(auto i=page.offset;i<end;++i) result.entries.push_back(std::move(entries[i])); if(end<result.total) result.next_offset=end; return result;
}
JobInfo ServiceJobs::cancel(JobHandle h) {
    std::lock_guard lock(state_->mutex); auto j=state_->lookup(h);
    if(!terminal(j->info.state) && j->info.state!=JobState::Publishing) {
        j->stop.request_stop(); j->info.cancel_requested=true;
        if(j->info.state==JobState::Queued) { j->info.state=JobState::Cancelled; j->info.error_code="cancelled"; std::erase(state_->queue,j);
            std::lock_guard reservation_lock(reservation_mutex); reservations.erase(h.value); active_journals.erase(h.value); j->rebuilt_files.clear(); }
        state_->store(*j);
    }
    return state_->info(*j);
}
void ServiceJobs::close(JobHandle h)
{
    std::lock_guard lock(state_->mutex);
    auto j=state_->lookup(h);
    if(!terminal(j->info.state)) refuse(ServiceErrorCode::ProjectBusy,"only terminal jobs may close");
    std::lock_guard journal_lock(journal_mutex);
    if(j->input && j->input->job_state_directory()!=j->journal.parent_path())
        refuse(ServiceErrorCode::InvalidPath,"journal ancestry changed");
    detail::service_no_link(j->journal);
    const auto temporary=fs::path(j->journal.native()+fs::path(".next").native());
    detail::service_no_link(temporary);
    for(const auto& path:{j->journal,temporary}) {
        if(fs::exists(path) && !fs::is_regular_file(path))
            refuse(ServiceErrorCode::InvalidPath,"closed job storage is not a regular file");
    }
    fs::remove(temporary);
    fs::remove(j->journal);
    j->closed=true;
    state_->jobs.erase(h.value);
}
JobScanApplyResult ServiceJobs::apply_scan(JobHandle h,DraftHandle draft,std::uint64_t generation,std::string description) {
    auto proposal=[&]{std::lock_guard lock(state_->mutex); auto j=state_->lookup(h); if(j->info.state!=JobState::Succeeded || !j->proposal) refuse(ServiceErrorCode::InvalidRequest,"This job has no scan proposal available to apply"); return *j->proposal;}();
    auto applied=state_->service.apply_scan(draft,generation,proposal,std::move(description)); return {std::move(applied.draft),std::move(applied.scan),std::move(applied.operation)};
}
} // namespace diffzilla
