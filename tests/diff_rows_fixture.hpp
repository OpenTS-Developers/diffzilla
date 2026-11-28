#pragma once
#include "diff_fixture.hpp"

namespace diffzilla::testing {
struct DiffRowsFixture {
    static constexpr std::size_t body_size=9001, row_count=body_size-4;
    std::filesystem::path root,image_path,object_path;
    explicit DiffRowsFixture(const std::filesystem::path& directory,bool changed_tail=true)
        :root(directory/"project"),image_path(directory/"original.exe"),object_path(directory/"rebuilt.obj"){
        SyntheticPe builder;builder.imports=false;builder.declare_table=false;auto bytes=builder.build();bytes.resize(0x2c00);
        std::fill(bytes.begin()+0x200,bytes.end(),std::byte{0});
        put_section(bytes,0,".text",0x1000,0x2400,0x200,0x2400,0x60000020);
        put_section(bytes,1,".rdata",0x4000,0x400,0x2600,0x400,0x40000040);
        put_section(bytes,2,".data",0x5000,0x200,0x2a00,0x200,0xc0000040);
        put32(bytes,SyntheticPe::optional+4,0x2400);put32(bytes,SyntheticPe::optional+24,0x4000);put32(bytes,SyntheticPe::optional+56,0x6000);
        std::vector<std::byte> body(body_size,std::byte{0x90});body[0]=std::byte{0xe9};put32(body,1,static_cast<std::uint32_t>(body_size-6));body.back()=std::byte{0xc3};
        std::copy(body.begin(),body.end(),bytes.begin()+0x200);const auto image=parse_pe(bytes);auto project=create_project(image,"Row retention","original.exe");
        const auto section=std::ranges::find_if(project.sections,[](const auto& s){return s.start.value==0x1000;})->id;
        project.modules={{"unit","Unit","unit.obj","modules/unit.toml"}};
        project.contributions={{"code","unit",section,Rva{0x1000},body_size,SectionKind::Code,1}};
        project.symbols={{"entry","Entry",{},"code",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,body_size}};
        save_project_new(project,root);
        const auto write=[](const auto& path,const auto& content){std::ofstream output(path,std::ios::binary);output.exceptions(std::ios::badbit|std::ios::failbit);
            output.write(reinterpret_cast<const char*>(content.data()),static_cast<std::streamsize>(content.size()));output.close();};
        write(image_path,bytes);if(changed_tail)body.back()=std::byte{0xcc};
        const auto artifact=emit_coff(ExportPlan({{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{body}}},
            {{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},body_size}},{}));write(object_path,artifact.bytes);
    }
};
} // namespace diffzilla::testing
