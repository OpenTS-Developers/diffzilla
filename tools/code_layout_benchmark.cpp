// Generated, in-memory metadata-axis workload. The PE bytes are never executed.
#include "code_layout.hpp"
#include "diffzilla/listing.hpp"
#include "discovery_fixture.hpp"
#include <algorithm>
#include <string>
#include <chrono>
#include <iostream>
#include <stdexcept>

using namespace diffzilla;
int main(int argc,char** argv)
{
    try {
        const auto population=argc>1 ? std::stoul(argv[1]):100000;
        const auto modules=argc>2 ? std::stoul(argv[2]):16;
        const auto iterations=argc>3 ? std::stoul(argv[3]):3;
        const bool discovery=argc>4 && std::string_view{argv[4]}=="discovery";
        if(argc>4 && !discovery) throw std::runtime_error("optional mode must be discovery");
        if(!population || population>1000000 || !modules || modules>256 || !iterations || iterations>1000)
            throw std::runtime_error("use population 1..1000000, modules 1..256, iterations 1..1000");
        auto bytes=testing::switch_bytes();
        std::fill(bytes.begin()+0x200,bytes.begin()+0x400,std::byte{0xc3});
        const auto image_end=static_cast<std::uint32_t>((0x3000+population+0xfff)&~std::size_t{0xfff});
        testing::put32(bytes,testing::SyntheticPe::optional+56,image_end);
        testing::put_section(bytes,2,".data",0x3000,static_cast<std::uint32_t>(population),0,0,0xc0000080);
        const auto image=parse_pe(bytes);
        auto project=testing::discovery_project(image);
        project.modules.clear();
        project.sections.push_back({"bss",".bss",Rva{0x3000},0x3000+population});
        project.contributions.reserve(population+modules);project.symbols.reserve(population+modules);
        for(std::size_t i=0;i<modules;++i) {
            const auto module="module-"+std::to_string(i),owner="code-"+std::to_string(i);
            const auto address=static_cast<std::uint32_t>(0x1000+i);
            project.modules.push_back({module,module,module+".obj","modules/"+module+".toml"});
            project.contributions.push_back({owner,module,"text",Rva{address},1,SectionKind::Code});
            project.symbols.push_back({"function-"+std::to_string(i),"function_"+std::to_string(i),{},owner,Rva{address},SymbolBinding::External,SymbolKind::Function,1});
        }
        for(std::size_t i=0;i<population;++i) {
            const auto owner="data-"+std::to_string(i);const auto address=static_cast<std::uint32_t>(0x3000+i);
            project.contributions.push_back({owner,"module-0","bss",Rva{address},1,SectionKind::Bss});
            project.symbols.push_back({"symbol-"+std::to_string(i),"data_"+std::to_string(i),{},owner,Rva{address},SymbolBinding::Local,SymbolKind::Data,1});
        }
        validate_structure(project);
        std::unique_ptr<Listing> listing;
        if(discovery) listing=std::make_unique<Listing>(project,&image);
        for(std::size_t iteration=0;iteration<iterations;++iteration) {
            std::size_t diagnostics=0;
            const auto start=std::chrono::steady_clock::now();
            if(discovery) {
                const auto proposal=listing->discover_function(Rva{0x1000});
                if(!proposal.complete || !proposal.safe_layout || proposal.executable.size()!=1 || proposal.analyzed_bytes!=1)
                    throw std::runtime_error("generated RET discovery changed");
            } else {
#ifdef DIFFZILLA_LEGACY_LAYOUT_BENCHMARK
                for(const auto& module:project.modules)
                    diagnostics+=detail::code_layout_diagnostics(project,image,module.id).size();
#else
                detail::CodeLayoutContext context(project,image);
                for(const auto& module:project.modules) diagnostics+=context.diagnostics(module.id).size();
#endif
            }
            const auto ms=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-start).count();
            if(diagnostics) throw std::runtime_error("generated RET-only modules produced diagnostics");
            std::cout<<"{\"operation\":\""<<(discovery?"discovery":"diagnostics")<<"\",\"population\":"<<population<<",\"modules\":"<<modules<<",\"iteration\":"<<iteration
                     <<",\"diagnostics\":"<<diagnostics<<",\"ms\":"<<ms<<"}\n";
        }
    } catch(const std::exception& error) {std::cerr<<error.what()<<'\n';return 1;}
}
