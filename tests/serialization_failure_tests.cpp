#include "query_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "allocation_counter.hpp"
#include <algorithm>
#include <random>
#include <chrono>
#include <iostream>
#include <set>
#ifdef _DEBUG
#error Run serialization allocation injection only in Release.
#endif
namespace {
using namespace diffzilla;
void require(bool ok,const char* message) {if(!ok) throw std::runtime_error(message);}
struct Directory {
    std::filesystem::path path=std::filesystem::temp_directory_path()/
        ("diffzilla-serialize-fault-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" + std::to_string(std::random_device{}()));
    Directory() {require(std::filesystem::create_directory(path),"Fixture collision");}
    ~Directory() {std::error_code ignored;std::filesystem::remove_all(path,ignored);}
};
bool same(const ProjectChanges& a,const ProjectChanges& b) {
    if(a.before_digest()!=b.before_digest() || a.after_digest()!=b.after_digest() || a.description()!=b.description()
        || a.files().size()!=b.files().size() || !std::ranges::equal(a.entities(),b.entities())) return false;
    for(std::size_t i=0;i<a.files().size();++i) {
        const auto& x=a.files()[i];const auto& y=b.files()[i];
        if(x.path!=y.path || x.before!=y.before || x.after!=y.after) return false;
    }return true;
}
}
int main() {
    try {
        using namespace diffzilla;using namespace diffzilla::benchmark;
        Directory directory;auto initial=testing::query_fixture();
        for(auto& type:initial.types) type.bundle="types/shared.toml";
        save_project_new(initial,directory.path/"project");const auto snapshot=load_project_snapshot(directory.path/"project");
        const auto disk_before=snapshot.project().files;const auto digest_before=snapshot.project().digest;
        auto draft=snapshot.project();auto& changed=*std::ranges::find(draft.types,"type-a",&OpaqueType::id);changed.name="A";
        const auto tiny=prepare_project_changes(snapshot,draft,"Serializer failure gate");std::size_t second=std::string::npos;
        for(const auto& file:tiny.files()) if(file.path=="types/shared.toml" && file.after) second=file.after->find("[types.type-b]");
        require(second!=std::string::npos,"Serializer fixture lost its second type");
        std::set<std::size_t> lengths;
        for(std::size_t boundary:{128u,256u,512u,1024u}) for(std::size_t delta=0;delta<4;++delta)
            if(boundary>=second+delta) lengths.insert(1+boundary-second-delta);
        std::uint64_t refusals=0,correct_fallbacks=0;
        for(auto length:lengths) {
            changed.name=std::string(length,'A');
            begin_allocations();const auto expected=prepare_project_changes(snapshot,draft,"Serializer failure gate");const auto work=end_allocations();
            require(work.calls>0,"Serializer allocation control is inactive");
            for(std::uint64_t point=0;point<work.calls;++point) {
                std::optional<ProjectChanges> result;bool refused=false;
                fail_allocation_after(point);
                try {result.emplace(prepare_project_changes(snapshot,draft,"Serializer failure gate"));}
                catch(const std::exception&) {refused=true;}
                catch(...) {end_allocation_failure();throw;}
                const bool injected=end_allocation_failure();require(injected,"Serializer fault position was not reached");
                if(refused) ++refusals;
                else {
                    if(!result || !same(*result,expected)) std::cerr<<"Incorrect serializer success length="<<length<<" position="<<point
                        <<" expected="<<expected.after_digest()<<" actual="<<(result?result->after_digest():"missing")<<'\n';
                    require(result && same(*result,expected),"Allocation failure returned changed files/digest/effects");++correct_fallbacks;
                }
                require(snapshot.project().digest==digest_before && snapshot.project().files==disk_before
                    && changed.name==std::string(length,'A') && draft.types.size()==2,"Serializer failure mutated its source");
                const auto retry=prepare_project_changes(snapshot,draft,"Serializer failure gate");
                require(same(retry,expected),"Serializer retry changed exact output/effects");
            }
            std::cout<<"Serializer length="<<length<<" mandatory positions="<<work.calls<<'\n'<<std::flush;
        }
        const auto reloaded=load_project_snapshot(directory.path/"project");
        require(reloaded.project().digest==digest_before && reloaded.project().files==disk_before,"Read-only preparation published changes");
        std::cout<<"Serializer exact refusal/retry gate: refusals="<<refusals<<" correct_fallbacks="<<correct_fallbacks
            <<" lengths="<<lengths.size()<<'\n';return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
