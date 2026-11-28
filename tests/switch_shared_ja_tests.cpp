#include "diffzilla/project.hpp"
#include "synthetic_pe.hpp"
#include "json.hpp"
#include <algorithm>
#include <iostream>
#include <set>
#include "test_case.hpp"

using namespace diffzilla;
using Json = nlohmann::json;
namespace {
using ::diffzilla::test::require;
struct Fixture { PeImage image; Project project; Json detail; };
Fixture fixture(std::string_view variant) {
    // Source-generated equivalent-comparison join, including a second sibling dispatch.
    std::vector<unsigned char> code{0x8b,0x44,0x24,0x04,0x8b,0x4c,0x24,0x08,0x8b,0x54,0x24,0x0c,
        0xbb,0x07,0,0,0,0x90,0x90,0x90,
        0x83,0xf8,0x07,0x75,0x0f,0x39,0x05,0x00,0x11,0x40,0x00,0x75,0x04,
        0x85,0xc9,0x74,0x10,0x83,0xf8,0x07,0x0f,0x87,0x18,0,0,0,
        0xff,0x24,0x85,0,0,0,0,0xc3,0x83,0xfa,0x03,0x77,0x0b,
        0xff,0x24,0x95,0,0,0,0,0xc3,0xc3,0xc3,0xc3,0xc3};
    if (variant == "bound") code[22] = 8;
    if (variant == "reverse") { code[20] = 0x39; code[21] = 0xc3; code[22] = 0x90; }
    if (variant == "register") code[21] = 0xfa;
    if (variant == "unguarded-branch") { code[17] = 0x74; code[18] = 21; }
    std::vector<unsigned char> edge;
    if (variant == "eax") edge = {0x8b,0xc1};
    if (variant == "al") edge = {0x8a,0xc1};
    if (variant == "ah") edge = {0x8a,0xe1};
    if (variant == "flags") edge = {0x85,0xf6};
    if (variant == "unknown-write") edge = {0x0f,0xc8};
    if (variant == "harmless-mov") edge = {0x8b,0xf2};
    if (variant == "call") edge = {0xe8,0,0,0,0};
    std::optional<std::uint32_t> call_field;
    if (!edge.empty()) {
        const auto at = code.size();
        code[24] = static_cast<unsigned char>(at-25);
        if (variant == "call") call_field = static_cast<std::uint32_t>(0x1000+at+1);
        code.insert(code.end(),edge.begin(),edge.end());
        const auto jump = code.size();
        code.insert(code.end(),{0xeb,static_cast<unsigned char>(40-(jump+2))});
    }
    const auto executable = static_cast<std::uint32_t>(code.size());
    if (code.size()%4) code.insert(code.end(),4-code.size()%4,0x90);
    const auto table = static_cast<std::uint32_t>(0x1000+code.size());
    testing::SyntheticPe shape; shape.imports = false; auto bytes = shape.build();
    for (std::size_t i=0;i<code.size();++i) bytes.at(0x200+i)=static_cast<std::byte>(code[i]);
    testing::put32(bytes,0x200+49,0x400000+table);
    testing::put32(bytes,0x200+62,0x400000+table+32);
    if (call_field) {
        testing::put32(bytes,0x200+*call_field-0x1000,0x1150-(*call_field+4));
        bytes.at(0x350)=std::byte{0xc3};
    }
    for (unsigned i=0;i<8;++i) testing::put32(bytes,0x200+table-0x1000+4*i,
        0x401000+(i==0?54:66+(i-1)%4));
    for (unsigned i=0;i<4;++i) testing::put32(bytes,0x220+table-0x1000+4*i,0x401042+i);
    if (variant == "incoming") testing::put32(bytes,0x300,0x401028);
    auto image = parse_pe(std::move(bytes));
    Project p; p.id="shared-project";p.name="Synthetic shared JA proof";
    p.image={"image","synthetic.exe",image.sha256(),image.image_base(),image.image_size()};
    p.schema_version=3;p.required_features={{"function-owned-switch-storage",2}};
    p.sections={{"text",".text",Rva{0x1000},0x1200}};
    p.modules={{"module","Module","module.obj",{}}};
    p.contributions={{"allocation","module","text",Rva{0x1000},0x180,SectionKind::Code,1}};
    p.symbols={{"function","_shared_ja",{},"allocation",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,executable},
        {"table8","table8",{},"allocation",Rva{table},SymbolBinding::Local,SymbolKind::Data,32},
        {"table4","table4",{},"allocation",Rva{table+32},SymbolBinding::Local,SymbolKind::Data,16},
        {"global","global",{},"allocation",Rva{0x1100},SymbolBinding::Local,SymbolKind::Data,4}};
    p.references={{"memory","allocation",Rva{0x101b},RelocationKind::Dir32,"global",0,Rva{0x1100},ReferenceState::Accepted,"native-source:1"},
        {"dispatch8","allocation",Rva{0x1031},RelocationKind::Dir32,"table8",0,Rva{table},ReferenceState::Accepted,"native-source:2"},
        {"dispatch4","allocation",Rva{0x103e},RelocationKind::Dir32,"table4",0,Rva{table+32},ReferenceState::Accepted,"native-source:3"}};
    for(unsigned i=0;i<8;++i) p.references.push_back({"entry8-"+std::to_string(i),"allocation",Rva{table+4*i},RelocationKind::Dir32,
        "function",i==0?54:66+(i-1)%4,Rva{0x1000+(i==0?54:66+(i-1)%4)},ReferenceState::Accepted,"native-source:4"});
    for(unsigned i=0;i<4;++i) p.references.push_back({"entry4-"+std::to_string(i),"allocation",Rva{table+32+4*i},RelocationKind::Dir32,
        "function",66+i,Rva{0x1042+i},ReferenceState::Accepted,"native-source:5"});
    if (call_field) {
        p.symbols.push_back({"callee","callee",{},"allocation",Rva{0x1150},SymbolBinding::External,SymbolKind::Function,1});
        p.references.push_back({"call","allocation",Rva{*call_field},RelocationKind::Rel32,"callee",0,Rva{0x1150},ReferenceState::Accepted,"native-source:6"});
    }
    if (variant=="incoming") p.references.push_back({"incoming","allocation",Rva{0x1100},RelocationKind::Dir32,"function",40,Rva{0x1028},ReferenceState::Accepted,"native-source:7"});
    p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"native-source","Synthetic native facts",sha256("native facts"),"8"}}}};
    Json detail={{"version",2},{"image_sha256",image.sha256()},{"owner_rva","0x1000"},{"owner_size",std::to_string(executable)},
        {"executable_size",std::to_string(executable)},{"storage_end",std::to_string(table+48)},
        {"code",Json::array({{{"rva","0x1000"},{"size",std::to_string(executable)}}})},
        {"tables",Json::array({{{"symbol","table8"},{"rva",std::to_string(table)},{"size","32"},{"dispatches",Json::array({"dispatch8"})},{"selectors",Json::array()}},
            {{"symbol","table4"},{"rva",std::to_string(table+32)},{"size","16"},{"dispatches",Json::array({"dispatch4"})},{"selectors",Json::array()}}})},
        {"aliases",Json::array()},{"dependency_digest",""}};
    if (variant=="sibling") detail["tables"].erase(1);
    if (variant=="geometry") ++*p.symbols[0].size;
    if (variant=="rejected-entry") p.references[3].state=ReferenceState::Rejected;
    return {std::move(image),std::move(p),std::move(detail)};
}
void positive(std::string_view variant) {
    auto f=fixture(variant);
    const auto detail=prepare_function_switch_storage_v2(f.project,f.image,"function",f.detail.dump());
    // A proof Source is provenance, not a recursive digest dependency.
    f.project.extra_tables[0].rows.push_back({"proof-source","Reviewed synthetic shared JA",sha256(detail),"1"});
    f.project.extra_tables.push_back({"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},
        {{"proof","function-owned-switch-storage-v2","function","proof-source","1",detail}}});
    const auto result=function_switch_storage(f.project,&f.image);
    require(result.size()==1 && result[0].tables.size()==2,"Shared JA lost whole-owner sibling closure");
    require(result[0].tables[0].entry_ids.size()==8 && result[0].tables[1].entry_ids.size()==4,"Shared JA pointer identity count");
}
void negative(std::string_view variant) {
    auto f=fixture(variant);
    bool refused=false;
    try { (void)prepare_function_switch_storage_v2(f.project,f.image,"function",f.detail.dump()); }
    catch(const ValidationError&) { refused=true; }
    require(refused,"Shared JA negative accepted: "+std::string(variant));
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"positive", [] { positive("equivalent"); }},
        {"positive_2", [] { positive("harmless-mov"); }},
        {"negative", [] { for (const auto* variant:{"bound","reverse","register","eax","al","ah","flags","unknown-write","call","unguarded-branch",
                                 "incoming","geometry","sibling","rejected-entry"}) negative(variant); }},
    });
}
