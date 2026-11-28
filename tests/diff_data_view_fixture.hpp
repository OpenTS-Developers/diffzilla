#pragma once
#include "../src/data_view.hpp"
#include "synthetic_pe.hpp"

// Source-generated mapping/image evidence. Generated PE images are data only.
namespace diffzilla::testing {
inline PeImage diff_data_view_image(bool bss = false)
{
    SyntheticPe shape; shape.imports = false; auto bytes = shape.build();
    if (bss) put_section(bytes,2,".bss",0x3000,0x200,0,0,0xc0000080);
    const unsigned start = bss ? 0x3000 : 0x2100;
    put32(bytes,0x202,0x400000 + start + 4);
    bytes[0x206] = std::byte{0xe8}; put32(bytes,0x207,static_cast<std::uint32_t>(std::int64_t(start + 6) - 0x100b));
    bytes[0x20b] = std::byte{0xc3};
    if (!bss) put32(bytes,SyntheticPe::at(start + 8),0x400000 + start);
    return parse_pe(std::move(bytes));
}
inline Project diff_data_view_project(const PeImage& image, bool bss = false, bool reject_inside = false)
{
    const unsigned start = bss ? 0x3000 : 0x2100;
    Project project; project.id = "view-project"; project.name = "Diff data views";
    project.image = {"image","original.exe",image.sha256(),image.image_base(),image.image_size()};
    project.sections = {{"text",".text",Rva{0x1000},0x1200},
        {"data",bss ? ".bss" : ".rdata",Rva{bss ? 0x3000u : 0x2000u},bss ? 0x3200u : 0x2400u}};
    project.modules = {{"owner-module","Owner","owner.obj","modules/owner.toml"},
        {"caller-module","Caller","caller.obj","modules/caller.toml"}};
    project.contributions = {{"owner-allocation","owner-module","data",Rva{start},32,bss ? SectionKind::Bss : SectionKind::ReadOnlyData,4},
        {"caller-allocation","caller-module","text",Rva{0x1000},16,SectionKind::Code,1}};
    project.symbols = {{"owner","_owner",{},"owner-allocation",Rva{start},SymbolBinding::External,SymbolKind::Data,16},
        {"view","_view",{},"owner-allocation",Rva{start + 4},SymbolBinding::External,SymbolKind::Data,4},
        {"unknown","_unknown",{},"owner-allocation",Rva{start + 1},SymbolBinding::Local,SymbolKind::Data,std::nullopt},
        {"same","_same",{},"owner-allocation",Rva{start},SymbolBinding::Local,SymbolKind::Data,std::nullopt},
        {"partial","_partial",{},"owner-allocation",Rva{start + 9},SymbolBinding::Local,SymbolKind::Data,1},
        {"head","_head",{},"owner-allocation",Rva{start + 8},SymbolBinding::Local,SymbolKind::Data,2},
        {"ordinary","_ordinary",{},"owner-allocation",Rva{start + 24},SymbolBinding::External,SymbolKind::Data,4}};
    project.references = {{"incoming","caller-allocation",Rva{0x1002},RelocationKind::Dir32,"view",0,Rva{start + 4}},
        {"relative","caller-allocation",Rva{0x1007},RelocationKind::Rel32,"view",2,Rva{start + 6}}};
    if (!bss) project.references.push_back({"inside","owner-allocation",Rva{start + 8},RelocationKind::Dir32,"owner",0,Rva{start}});
    if (!bss && reject_inside) project.references.back().state = ReferenceState::Rejected;
    project.extra_tables = {{"sources.csv",{"id","label","sha256","records"},
        {{"review-source","Synthetic reviewed data layout",sha256("synthetic independent review"),"1"}}}};
    std::string descriptor = R"json({"contract":"ordinary-data-view-v1","version":1,"image_sha256":"$IMAGE",
        "provenance":{"source":"review-source","record":"1"},
        "owner":{"symbol":"owner","contribution":"owner-allocation","rva":"$RVA","logical_size":"16"},
        "views":[{"symbol":"view","byte_offset":"4","extent":"4"},
                 {"symbol":"unknown","byte_offset":"1","extent":null},
                 {"symbol":"same","byte_offset":"0","extent":null},
                 {"symbol":"partial","byte_offset":"9","extent":"1"},
                 {"symbol":"head","byte_offset":"8","extent":"2"}],"dependency_digest":""})json";
    descriptor.replace(descriptor.find("$IMAGE"),6,image.sha256());
    descriptor.replace(descriptor.find("$RVA"),4,std::to_string(start));
    const auto prepared = detail::prepare_ordinary_data_view_v1(project,image,"owner",descriptor);
    project.schema_version = 3; project.required_features["ordinary-data-view"] = 1;
    project.extra_tables.push_back({"evidence/data.csv",{"id","kind","entity","source","record","detail"},
        {{"view-proof","ordinary-data-view-v1","owner","review-source","1",prepared}}});
    return project;
}
} // namespace diffzilla::testing
