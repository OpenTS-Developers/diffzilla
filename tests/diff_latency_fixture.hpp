#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include <algorithm>
#include <array>
#include <fstream>

namespace diffzilla::testing {
struct DiffLatencyFixture { std::filesystem::path project,image,object; };
inline DiffLatencyFixture make_diff_latency_fixture(const std::filesystem::path& directory,bool long_function=false,
    ReferenceState data_state=ReferenceState::Unresolved)
{
    constexpr unsigned allocations=10000,fields=10;
    constexpr std::uint32_t bytes_per_owner=0x100,data_size=allocations*bytes_per_owner;
    SyntheticPe builder;builder.imports=false;builder.declare_table=false;auto bytes=builder.build();
    const std::uint32_t data_raw=long_function?0x1600:0x800;
    bytes.resize(data_raw+data_size);
    if(long_function){
        put_section(bytes,0,".text",0x1000,0x1000,0x200,0x1000,0x60000020);
        put_section(bytes,1,".rdata",0x2000,0x400,0x1200,0x400,0x40000040);
        put32(bytes,SyntheticPe::optional+4,0x1000);
    }
    put_section(bytes,2,".data",0x3000,data_size,data_raw,data_size,0xc0000040);
    put32(bytes,SyntheticPe::optional+56,0x3000+data_size);
    put32(bytes,SyntheticPe::optional+8,0x400+data_size);
    std::vector<std::byte> body{std::byte{0xa1},std::byte{0},std::byte{0x30},std::byte{0x40},std::byte{0}};
    if(long_function){
        constexpr std::array<unsigned,5> opcodes{0x40,0x49,0x92,0xfc,0x90};
        for(unsigned n=0;n<1998;++n)body.push_back(std::byte(opcodes[n%opcodes.size()]));
    }
    body.push_back(std::byte{0xc3});std::copy(body.begin(),body.end(),bytes.begin()+0x200);
    const auto image=parse_pe(bytes);auto project=create_project(image,"Retained diff latency","synthetic.exe");
    const auto text=std::ranges::find_if(project.sections,[](const auto& section){return section.start.value==0x1000;})->id;
    const auto data=std::ranges::find_if(project.sections,[](const auto& section){return section.start.value==0x3000;})->id;
    project.modules={{"unit","Unit","unit.obj","modules/unit.toml"}};
    project.contributions={{"code","unit",text,Rva{0x1000},body.size(),SectionKind::Code,1}};
    project.symbols={{"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,body.size()}};
    for(unsigned n=0;n<allocations;++n){
        const auto suffix=std::to_string(n),owner="c"+suffix;const auto start=0x3000+n*bytes_per_owner;
        project.contributions.push_back({owner,"unit",data,Rva{start},bytes_per_owner,SectionKind::Data,4});
        project.symbols.push_back({"s"+suffix,"_s"+suffix,{},owner,Rva{start},SymbolBinding::External,SymbolKind::Data});
        project.symbols.push_back({"x"+suffix,"_x"+suffix});
        for(unsigned k=0;k<fields;++k)project.references.push_back({"r"+suffix+"-"+std::to_string(k),owner,Rva{start+k*8},RelocationKind::Dir32,
            "x"+std::to_string((n*7+k)%allocations),0,std::nullopt,data_state});
    }
    project.references.push_back({"entry-field","code",Rva{0x1001},RelocationKind::Dir32,"s0",0,Rva{0x3000}});
    DiffLatencyFixture result{directory/"project",directory/"original.exe",directory/"rebuilt.obj"};
    save_project_new(project,result.project);
    const auto write=[](const auto& path,const auto& data){
        std::ofstream output(path,std::ios::binary);output.exceptions(std::ios::badbit|std::ios::failbit);
        output.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));output.close();
    };
    write(result.image,bytes);
    Section section{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{body}};
    const auto object=emit_coff(ExportPlan({section},
        {{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},body.size()},
         {"value","_s0",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x3000}},{}}},
        {{"field","code",1,RelocationKind::Dir32,"value",0}}));
    write(result.object,object.bytes);return result;
}
} // namespace diffzilla::testing
