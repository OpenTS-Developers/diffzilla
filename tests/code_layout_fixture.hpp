#pragma once
#include "discovery_fixture.hpp"

namespace diffzilla::testing {
inline std::vector<std::byte> layout_bytes(unsigned per_module, bool near)
{
    auto bytes=switch_bytes();
    std::fill(bytes.begin()+0x200,bytes.begin()+0x400,std::byte{0xcc});
    const unsigned length=near ? 5:2;
    for(unsigned i=0;i<per_module*2;++i) {
        const auto offset=0x200+i*(length+1);bytes[offset]=near ? std::byte{0xe9}:std::byte{0xeb};
        for(unsigned j=1;j<length;++j) bytes[offset+j]=std::byte{0};
    }
    return bytes;
}
inline Project layout_project(const PeImage& image,unsigned per_module,bool near)
{
    auto p=discovery_project(image);
    p.modules.push_back({"second","second","second.obj","modules/second.toml"});
    const unsigned length=near ? 5:2;
    for(unsigned i=0;i<per_module*2;++i) {
        const auto id="code-"+std::to_string(i),data="data-"+std::to_string(i);
        const auto module=i<per_module ? "module":"second";
        const auto address=0x1000+i*(length+1);
        p.contributions.push_back({id,module,"text",Rva{address},length,SectionKind::Code});
        p.contributions.push_back({data,module,"text",Rva{address+length},1,SectionKind::Data});
        p.symbols.push_back({"function-"+std::to_string(i),"function_"+std::to_string(i),{},id,Rva{address},SymbolBinding::External,SymbolKind::Function,length});
        if(near) {
            ProjectReference ref;ref.id="field-"+std::to_string(i);ref.contribution_id=id;
            ref.source=Rva{address+1};ref.kind=RelocationKind::Dir32;ref.target_id=p.symbols.back().id;
            p.references.push_back(ref);
        }
    }
    return p;
}
}
