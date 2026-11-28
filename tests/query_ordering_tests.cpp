#include "diffzilla/query.hpp"
#include "allocation_counter.hpp"
#include <iostream>
#include <algorithm>
#include <stdexcept>
using namespace diffzilla;
void require(bool condition,const char* message) { if (!condition) throw std::runtime_error(message); }
int main() {
    try {
        benchmark::begin_allocations(); const std::string control(16384,'c'); const auto active=benchmark::end_allocations();
        require(active.requested_bytes>=16385 && control.size()==16384,"Selected-catalog allocation counter inactive");
        bool bounded=true;
        for(const auto population : {64u,1024u,4096u}) {
            Project project; project.id="project"; project.name="Ordering allocation";
            project.image={"image","synthetic.exe",std::string(64,'a'),0x400000,0x4000};
            for(unsigned i=0;i<population;++i) project.symbols.push_back({std::string(80,'s')+std::to_string(i),std::string(48,'n'),{},{},{}});
            std::vector<std::string> expected;
            for (const auto& symbol : project.symbols) expected.push_back(symbol.id);
            std::sort(expected.begin(),expected.end());
            ProjectQueries query(project);
            benchmark::begin_allocations(); const auto page=query.symbols({}, {0,7}); const auto measured=benchmark::end_allocations();
            require(page.total==population && page.entries.size()==7,"Ordering allocation fixture lost symbols");
            for(std::size_t i=0;i<7;++i) require(page.entries[i].id==expected[i],"Long-ID ordering changed");
            const auto limit=std::uint64_t{64}*population+8192;
            bounded=bounded && measured.requested_bytes<=limit;
            std::cout<<"{\"population\":"<<population<<",\"calls\":"<<measured.calls<<",\"bytes\":"<<measured.requested_bytes<<",\"bound\":"<<limit<<"}\n";
        }
        require(bounded,"Catalog sorting copied IDs during comparison"); return 0;
    } catch(const std::exception& error) { std::cerr<<error.what()<<'\n';return 1; }
}
