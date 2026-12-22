#include "switch_storage_v2.hpp"
#include "diff_project_bytes.hpp"
#include "switch_storage_budget.hpp"
#include "revision_editor.hpp"
#include "storage_compiler_fixture.hpp"
#include "synthetic_pe.hpp"
#include "json.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/names_list.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/record_sizes.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <cstdio>
#include <iostream>
#include <stop_token>
#include <thread>
#include "test_case.hpp"
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

using namespace diffzilla;
using Json=nlohmann::json;
namespace {
using ::diffzilla::test::require;
template<class F>void rejects(F f,std::string_view part={}) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try{f();}catch(const ValidationError& e){require(part.empty() || std::string_view(e.what()).find(part)!=std::string_view::npos,e.what());return;}
    throw std::runtime_error("expected refusal: "+std::string(part));
}
struct Fixture { PeImage image;Project project;Json detail; };
std::vector<std::byte> original(const Fixture& f){return {f.image.bytes().begin(),f.image.bytes().end()};}
void replace_image(Fixture& f,std::vector<std::byte> bytes){f.image=parse_pe(std::move(bytes));f.project.image.sha256=f.image.sha256();f.detail["image_sha256"]=f.image.sha256();}
Fixture fixture(bool compressed=true,std::string_view variant={},unsigned slots=7,unsigned selectors=14) {
    std::vector<unsigned char> code;
    std::optional<std::size_t> external_call;
    std::optional<std::size_t> outside_branch;
    if(variant=="near16-jmp")code={0x66,0xe9,0,0};
    if(variant=="near16-jcc")code={0x66,0x0f,0x84,0,0};
    if(variant=="near16-call")code={0x66,0xe8,0xfc,0}; // RVA 0x1100 appears external, but actual EIP is truncated.
    if(variant=="near32-jmp")code={0xe9,0,0,0,0};
    if(variant=="near32-jcc")code={0x0f,0x84,0,0,0,0};
    if(variant=="loop32")code={0x31,0xc9,0x41,0xe2,0};
    if(variant=="xbegin")code={0xc7,0xf8,0,0,0,0};
    if(variant=="sysenter")code={0x0f,0x34};
    if(variant=="segment-ds")code={0x66,0x8c,0xe0,0x8e,0xd8}; // MOV AX,FS; MOV DS,AX
    if(variant=="pop-ds")code={0x1f};
    if(variant=="lds")code={0xc5,0x37}; // LDS ESI,[EDI] includes an implicit DS write.
    if(variant=="les")code={0xc4,0x37};
    if(variant=="lfs")code={0x0f,0xb4,0x37};
    if(variant=="lgs")code={0x0f,0xb5,0x37};
    if(variant=="lss")code={0x0f,0xb2,0x37};
    if(variant=="fs-read")code={0x64,0x8b,0x35,0,0,0,0}; // Unrelated MOV ESI,FS:[0] only reads FS.
    if(variant=="entry-call")code={0xe8,0xfb,0xff,0xff,0xff};
    if(variant=="outside-image-jmp") {code={0xe9,0,0,0,0};outside_branch=1;}
    if(variant=="outside-image-jcc") {code={0x0f,0x84,0,0,0,0};outside_branch=2;}
    if(variant=="bypass")code={0x75,0};
    // These calls can enter the later dispatch with an unknown index, before its guard.
    if(variant=="indirect-register-call")code={0xff,0xd7}; // CALL EDI
    if(variant=="indirect-memory-call")code={0xff,0x17}; // CALL DWORD PTR [EDI]
    // TEST clears OF, so INTO must fall through on the nonzero-ECX bypass path.
    if(variant=="into-bypass")code={0x85,0xc9,0x74,0x03,0xce,0xeb,0};
    if(variant=="int-bypass")code={0x85,0xc9,0x74,0x04,0xcd,0x03,0xeb,0};
    if(variant=="external-call" || variant=="outside-image-call") {external_call=0;code={0xe8,0,0,0,0};}
    code.insert(code.end(),{0x8b,0x44,0x24,0x04}); // unbounded argument
    if(variant.starts_with("mask"))code.insert(code.end(),{0x83,0xe0,static_cast<unsigned char>(slots-1)});
    else {
        const auto bound=compressed?selectors-1:slots-1;
        if(variant=="register")code.insert(code.end(),{0xbb,static_cast<unsigned char>(bound),0,0,0,0x90,0x3b,0xc3});
        else if(variant=="reversed")code.insert(code.end(),{0xbb,static_cast<unsigned char>(bound),0,0,0,0x3b,0xd8});
        else if(bound<=127)code.insert(code.end(),{0x83,0xf8,static_cast<unsigned char>(bound)});
        else code.insert(code.end(),{0x3d,static_cast<unsigned char>(bound),0,0,0});
        if(variant=="flags")code.insert(code.end(),{0x40}); // destroys EFLAGS
        else code.insert(code.end(),{0x89,0xf6}); // unrelated, preserves EFLAGS
    }
    std::size_t branch=0;
    if(variant!="mask"){branch=code.size();code.insert(code.end(),{static_cast<unsigned char>(variant=="mask-nonzero"?0x74:0x77),0});}
    if(variant=="rep")code.insert(code.end(),{0x89,0xc1,0xf3,0xa4,0x89,0xc8});
    if(variant=="index-write")code.insert(code.end(),{0xb0,0xff});
    if(variant=="call")code.insert(code.end(),{0xe8,0,0,0,0});
    if(variant=="external-call-clobber") {external_call=code.size();code.insert(code.end(),{0xe8,0,0,0,0});}
    std::size_t lookup=0;
    if(compressed){
        if(variant=="byte" || variant=="high-bits") {
            if(variant=="byte")code.insert(code.end(),{0x31,0xd2});
            lookup=code.size();code.insert(code.end(),{0x8a,0x90,0,0,0,0});
        }else{lookup=code.size();code.insert(code.end(),{static_cast<unsigned char>(variant=="signed"?0x0f:0x0f),
            static_cast<unsigned char>(variant=="signed"?0xbe:0xb6),0x90,0,0,0,0});}
    }
    const auto dispatch=code.size();
    code.insert(code.end(),{0xff,0x24,static_cast<unsigned char>(compressed?0x95:0x85),0,0,0,0});
    const auto case_at=code.size();code.insert(code.end(),{0xb8,0x2a,0,0,0,0xc3});
    const auto default_at=code.size();code.insert(code.end(),{0x31,0xc0,0xc3});
    if(variant=="sibling")code.insert(code.end(),{0xff,0xe2});
    if(variant=="fallthrough")code.back()=0x90;
    const auto executable=code.size();
    code.insert(code.end(),{0x90,0x90});const auto pointer_at=0x1000u+static_cast<unsigned>(code.size());
    const auto selector_at=pointer_at+4*slots;
    const auto end=selector_at+(compressed?selectors:0);
    if(branch)code[branch+1]=static_cast<unsigned char>(default_at-branch-2);
    if(variant=="bypass")code[1]=static_cast<unsigned char>((compressed?lookup:dispatch)-2);
    if(variant=="into-bypass")code[6]=static_cast<unsigned char>(dispatch-7);
    if(variant=="int-bypass")code[7]=static_cast<unsigned char>(dispatch-8);
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();bytes.resize(0x1200);
    testing::put16(bytes,shape.pe+6,1);testing::put32(bytes,shape.optional+56,0x3000);
    testing::put_section(bytes,0,".text",0x1000,0x1000,0x200,0x1000,0x60000020);
    for(std::size_t i=0;i<code.size();++i)bytes[0x200+i]=std::byte{code[i]};
    if(external_call) {
        const auto target=variant=="outside-image-call"?0x100000u:0x1100u;
        testing::put32(bytes,0x200+*external_call+1,static_cast<std::uint32_t>(target-(0x1000+*external_call+5)));
        bytes[0x300]=std::byte{0xc3}; // Direct callee outside owner; image bytes are never executed.
    }
    if(outside_branch)testing::put32(bytes,0x200+*outside_branch,
        static_cast<std::uint32_t>(-std::int64_t(0x1000+*outside_branch+4)-16));
    testing::put32(bytes,0x200+dispatch+3,0x400000+pointer_at);
    if(compressed)testing::put32(bytes,0x200+lookup+(variant=="byte" || variant=="high-bits"?2:3),0x400000+selector_at);
    for(unsigned i=0;i<slots;++i)testing::put32(bytes,0x200+pointer_at-0x1000+4*i,0x401000+static_cast<unsigned>(case_at));
    for(unsigned i=0;i<(compressed?selectors:0);++i)bytes[0x200+selector_at-0x1000+i]=std::byte{static_cast<unsigned char>(i%slots)};
    auto image=parse_pe(std::move(bytes));Project p;p.id="p";p.name="Synthetic v2";p.schema_version=3;p.required_features={{"function-owned-switch-storage",2}};
    p.image={"image","synthetic",image.sha256(),image.image_base(),image.image_size()};
    p.sections={{"text",".text",Rva{0x1000},0x2000}};p.modules={{"module","module","module.obj",{}}};
    p.contributions={{"allocation","module","text",Rva{0x1000},end-0x1000,SectionKind::Code,1}};
    p.symbols={{"function","_switch",{},"allocation",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,executable},
        {"table","native_compound",{},"allocation",Rva{pointer_at},SymbolBinding::Local,SymbolKind::Data,end-pointer_at},
        {"case","case_label",{},"allocation",Rva{0x1000u+static_cast<unsigned>(case_at)},SymbolBinding::Local,SymbolKind::Data,{}}};
    p.references={{"dispatch","allocation",Rva{0x1000u+static_cast<unsigned>(dispatch)+3},RelocationKind::Dir32,"table",0,Rva{pointer_at}}};
    if(compressed)p.references.push_back({"lookup","allocation",Rva{0x1000u+static_cast<unsigned>(lookup)+(variant=="byte" || variant=="high-bits"?2u:3u)},RelocationKind::Dir32,"table",4*slots,Rva{selector_at}});
    for(unsigned i=0;i<slots;++i){char id[50];std::snprintf(id,sizeof(id),"12345678-1234-5678-9abc-%012u",i);
        p.references.push_back({id,"allocation",Rva{pointer_at+4*i},RelocationKind::Dir32,"case",0,Rva{0x1000u+static_cast<unsigned>(case_at)}});}
    p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"source","Synthetic reviewed fixture",sha256("fixture"),"1"}}},
        {"evidence/v2.csv",{"id","kind","entity","source","record","detail"},{}}};
    Json selector_list=Json::array();if(compressed)selector_list.push_back({{"symbol","table"},{"rva",std::to_string(selector_at)},
        {"size",std::to_string(selectors)},{"lookups",Json::array({"lookup"})}});
    Json d={{"version",2},{"image_sha256",image.sha256()},{"owner_rva","0x1000"},{"owner_size",std::to_string(executable)},
        {"executable_size",std::to_string(executable)},{"storage_end",std::to_string(end)},
        {"code",Json::array({{{"rva","0x1000"},{"size",std::to_string(executable)}}})},
        {"tables",Json::array({{{"symbol","table"},{"rva",std::to_string(pointer_at)},{"size",std::to_string(slots*4)},
            {"dispatches",Json::array({"dispatch"})},{"selectors",selector_list}}})},{"aliases",Json::array()},{"dependency_digest",""}};
    return {std::move(image),std::move(p),std::move(d)};
}
std::string preview(Fixture& f,const NativeTaskControl* control=nullptr){return prepare_function_switch_storage_v2(f.project,f.image,"function",f.detail.dump(),control);}
std::vector<FunctionSwitchStorage> install(Fixture& f){auto ready=preview(f);f.project.extra_tables[1].rows={{"proof","function-owned-switch-storage-v2","function","source","1",ready}};
    return detail::function_switch_storage_v2(f.project,&f.image,"module",nullptr);}
Fixture cone_fixture(std::string_view variant) {
    auto f=fixture(false,"",2);
    std::vector<unsigned char> code;
    if(variant=="prefix-cycle") {
        code={0xbe,1,0,0,0,0xb9,8,0,0,0,0x83,0xc6,1,0x49,0x75,0xfa};
    } else if(variant=="prefix-descend") {
        code={0xbe,0xff,0xff,0xff,0xff,0x83,0xee,1,0x80,0x3f,0,0x75,0xf8};
    } else if(variant=="irreducible") {
        code={0xbe,1,0,0,0,0x85,0xff,0x75,5,0x83,0xc6,1,0xeb,3,0x83,0xc6,2,
            0x80,0x3b,0,0x74,6,0x85,0xff,0x75,0xef,0xeb,0xf2};
    } else if(variant=="index-cycle") {
        code={0x31,0xc0,0x83,0xc0,1,0x80,0x3f,0,0x75,0xf8};
    }
    if(variant!="index-cycle")code.insert(code.end(),{0x8b,0x44,0x24,0x04});
    const auto guard=code.size();
    if(variant!="index-cycle")code.insert(code.end(),{0x83,0xf8,1,0x77,0});
    const auto dispatch=code.size();code.insert(code.end(),{0xff,0x24,0x85,0,0,0,0});
    const auto case_at=code.size();
    if(variant=="suffix-cycle") {
        code.insert(code.end(),{0xbe,1,0,0,0,0xb9,8,0,0,0,0x83,0xc6,1,0x49,0x75,0xfa});
    } else if(variant=="safe-backedge" || variant=="bypass-backedge") {
        if(variant=="bypass-backedge")code.insert(code.end(),{0xb8,0xff,0,0,0});
        const auto branch=code.size();const auto target=variant=="safe-backedge"?guard:dispatch;
        code.insert(code.end(),{0xeb,static_cast<unsigned char>(target-branch-2)});
    } else if(variant=="suffix-call")code.insert(code.end(),{0xff,0xd7});
    else if(variant=="suffix-sibling")code.insert(code.end(),{0xff,0xe2});
    else if(variant=="suffix-segment")code.insert(code.end(),{0x8e,0xd8});
    else if(variant=="suffix-interrupt")code.push_back(0xcc);
    code.push_back(0xc3);const auto default_at=code.size();code.push_back(0xc3);
    const auto executable=code.size();
    if(variant!="index-cycle")code[guard+4]=static_cast<unsigned char>(default_at-guard-5);
    while(code.size()%4)code.push_back(0x90);
    const auto pointer=0x1000u+static_cast<unsigned>(code.size());
    auto bytes=original(f);for(std::size_t i=0;i<code.size();++i)bytes[0x200+i]=std::byte{code[i]};
    testing::put32(bytes,0x200+dispatch+3,0x400000+pointer);
    for(unsigned i=0;i<2;++i)testing::put32(bytes,0x200+pointer-0x1000+4*i,0x401000+static_cast<unsigned>(case_at));
    auto& p=f.project;p.contributions[0].size=pointer+8-0x1000;p.symbols[0].size=executable;
    p.symbols[1].rva=Rva{pointer};p.symbols[1].size=8;p.symbols[2].rva=Rva{0x1000u+static_cast<unsigned>(case_at)};
    p.references[0].source=Rva{0x1000u+static_cast<unsigned>(dispatch)+3};p.references[0].observed_target=Rva{pointer};
    for(unsigned i=1;i<p.references.size();++i){p.references[i].source=Rva{pointer+4*(i-1)};
        p.references[i].observed_target=p.symbols[2].rva;}
    auto& d=f.detail;d["owner_size"]=std::to_string(executable);d["executable_size"]=std::to_string(executable);
    d["code"][0]["size"]=std::to_string(executable);d["storage_end"]=std::to_string(pointer+8);d["tables"][0]["rva"]=std::to_string(pointer);
    replace_image(f,std::move(bytes));return f;
}
Fixture unsigned_fixture(unsigned char opcode,std::uint32_t bound,std::optional<std::uint32_t> input,
    unsigned taken,unsigned fallthrough) {
    auto f=fixture(false,"",2);std::vector<unsigned char> code;
    auto literal=[&](unsigned char opcode,std::uint32_t value) {
        code.push_back(opcode);for(unsigned i=0;i<4;++i)code.push_back(static_cast<unsigned char>(value>>(i*8)));
    };
    if(input)literal(0xb8,*input);else code={0x8b,0x44,0x24,4};
    literal(0x3d,bound);const auto branch=code.size();code.insert(code.end(),{opcode,0});
    literal(0xb8,fallthrough);const auto jump=code.size();code.insert(code.end(),{0xeb,0});
    const auto taken_at=code.size();literal(0xb8,taken);const auto dispatch=code.size();
    code.insert(code.end(),{0xff,0x24,0x85,0,0,0,0});const auto case_at=code.size();code.push_back(0xc3);
    const auto executable=code.size();code[branch+1]=static_cast<unsigned char>(taken_at-branch-2);
    code[jump+1]=static_cast<unsigned char>(dispatch-jump-2);while(code.size()%4)code.push_back(0x90);
    const auto pointer=0x1000u+static_cast<unsigned>(code.size());auto bytes=original(f);
    for(std::size_t i=0;i<code.size();++i)bytes[0x200+i]=std::byte{code[i]};
    testing::put32(bytes,0x200+dispatch+3,0x400000+pointer);
    for(unsigned i=0;i<2;++i)testing::put32(bytes,0x200+pointer-0x1000+4*i,0x401000+static_cast<unsigned>(case_at));
    auto& p=f.project;p.contributions[0].size=pointer+8-0x1000;p.symbols[0].size=executable;
    p.symbols[1].rva=Rva{pointer};p.symbols[1].size=8;p.symbols[2].rva=Rva{0x1000u+static_cast<unsigned>(case_at)};
    p.references[0].source=Rva{0x1000u+static_cast<unsigned>(dispatch)+3};p.references[0].observed_target=Rva{pointer};
    for(unsigned i=1;i<p.references.size();++i){p.references[i].source=Rva{pointer+4*(i-1)};p.references[i].observed_target=p.symbols[2].rva;}
    auto& d=f.detail;d["owner_size"]=std::to_string(executable);d["executable_size"]=std::to_string(executable);
    d["code"][0]["size"]=std::to_string(executable);d["storage_end"]=std::to_string(pointer+8);d["tables"][0]["rva"]=std::to_string(pointer);
    replace_image(f,std::move(bytes));return f;
}
void unsigned_tests() {
    for(auto opcode:{0x72u,0x73u,0x76u,0x77u})for(auto bound:{0u,1u,2u,UINT32_MAX-1,UINT32_MAX})
        for(auto input:{0u,1u,2u,UINT32_MAX-1,UINT32_MAX}) {
            const bool branch=opcode==0x72?input<bound:opcode==0x73?input>=bound:opcode==0x76?input<=bound:input>bound;
            for(bool bad_taken:{false,true}) {
                auto f=unsigned_fixture(static_cast<unsigned char>(opcode),bound,input,bad_taken?255:0,bad_taken?0:255);
                if(branch==bad_taken)rejects([&]{preview(f);},"unsigned pointer bounds");
                else require(install(f).size()==1,"unsigned boundary feasible-edge proof failed");
            }
        }
    for(auto opcode:{0x72u,0x73u,0x76u,0x77u}) {
        const auto bound=opcode<=0x73?0u:UINT32_MAX;
        const bool taken_possible=opcode==0x73 || opcode==0x76;
        auto f=unsigned_fixture(static_cast<unsigned char>(opcode),bound,std::nullopt,taken_possible?0:255,taken_possible?255:0);
        require(install(f).size()==1,"unsigned empty-edge overflow/underflow proof failed");
    }
}
void cone_tests() {
    for(auto variant:{"suffix-cycle","safe-backedge","prefix-cycle","prefix-descend","irreducible"}) {
        auto f=cone_fixture(variant);require(install(f).size()==1,"valid cone fixture refused");
    }
    {auto f=cone_fixture("index-cycle");rejects([&]{preview(f);},"unsigned pointer bounds");}
    {auto f=cone_fixture("bypass-backedge");rejects([&]{preview(f);},"unsigned pointer bounds");}
    for(auto variant:{"suffix-call","suffix-sibling","suffix-segment","suffix-interrupt"}) {
        auto f=cone_fixture(variant);rejects([&]{preview(f);});
    }
    for(auto phase:{"switch proof reverse cone","switch proof widening points","switch proof interval propagation"}) {
        auto f=cone_fixture("suffix-cycle");std::stop_source stop;bool reached=false;NativeTaskControl control{stop.get_token()};
        control.progress=[&](const NativeTaskProgress& progress){if(progress.phase==phase){reached=true;stop.request_stop();}};
        try{preview(f,&control);throw std::runtime_error("cone cancellation lost");}catch(const TaskCancelled&){}
        require(reached && f.project.extra_tables[1].rows.empty(),"cancelled cone proof mutated project");
    }
}
// A rename changes only names a storage digest frames. With the image the edit
// re-proves the owner and refreshes its digest; without one, or when anything
// else the digest covers changed too, it still refuses.
void rename_refresh_tests() {
    auto f=fixture();install(f);
    struct Saved {
        std::filesystem::path path=std::filesystem::temp_directory_path()
            /("diffzilla-switch-rename-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        ~Saved(){std::error_code ignored;std::filesystem::remove_all(path,ignored);}
    } saved;
    save_project_new(f.project,saved.path);
    const auto rename=[](std::string id,std::string name){SymbolPatch patch;patch.name=std::move(name);
        return std::vector<Operation>{SymbolOperation{std::move(id),EditMode::Update,patch}};};
    const auto proof=[](const Project& p){for(const auto& t:p.extra_tables)for(const auto& r:t.rows)if(r[0]=="proof")return r[5];
        throw std::runtime_error("storage proof row lost");};
    {ProjectEditor editor(load_project_snapshot(saved.path));
        rejects([&]{apply_operations(editor,rename("function","_renamed"),"Rename without image");},"stale project dependency digest");}
    {ProjectEditor editor(load_project_snapshot(saved.path));const auto old=proof(editor.draft());
        require(apply_operations(editor,rename("function","_renamed"),"Rename owner",std::nullopt,&f.image).changed,"owner rename refused");
        require(apply_operations(editor,rename("table","renamed_table"),"Rename table",std::nullopt,&f.image).changed,"table rename refused");
        auto before=Json::parse(old),after=Json::parse(proof(editor.draft()));
        require(before["dependency_digest"]!=after["dependency_digest"],"rename kept the stale digest");
        before.erase("dependency_digest");after.erase("dependency_digest");
        require(before==after,"rename refresh changed the storage relation");
        require(detail::function_switch_storage_v2(editor.draft(),&f.image,"module",nullptr).size()==1,"refreshed storage does not verify");
        require(editor.undo() && editor.undo() && proof(editor.draft())==old,"undo did not restore the reviewed digest");}
    {ProjectEditor editor(load_project_snapshot(saved.path));
        SymbolPatch patch;patch.name="_renamed";
        SymbolPatch sourced;sourced.provenance="source:1";
        const std::vector<Operation> ops{SymbolOperation{"function",EditMode::Update,patch},SymbolOperation{"case",EditMode::Update,sourced}};
        rejects([&]{apply_operations(editor,ops,"Rename and cite",std::nullopt,&f.image);},"stale project dependency digest");}
    // What a symbol is frames the proof as its name does. The edit re-proves it on the image,
    // so a label inside the owner can't quietly become a function: the proof itself says no.
    SymbolPatch code;code.kind=SymbolKind::Function;
    const std::vector<Operation> case_is_code{SymbolOperation{"case",EditMode::Update,code}};
    {ProjectEditor editor(load_project_snapshot(saved.path));
        rejects([&]{apply_operations(editor,case_is_code,"Kind without image");},"foreign data/function/EH symbol overlaps owner envelope");}
    {ProjectEditor editor(load_project_snapshot(saved.path));const auto old=proof(editor.draft());
        rejects([&]{apply_operations(editor,case_is_code,"Label is code",std::nullopt,&f.image);},"foreign data/function/EH symbol overlaps owner envelope");
        require(proof(editor.draft())==old,"a refused kind change left its digest behind");}
}
void names_list_rename_refresh_tests() {
    auto f=fixture();f.project.symbols.front().display_name="Old readable name";install(f);
    test::TempDir saved{"names-storage"};const auto root=saved.path()/"project";save_project_new(f.project,root);
    const auto function=[](const Project& project)->const ProjectSymbol& {
        const auto at=std::ranges::find(project.symbols,"function",&ProjectSymbol::id);
        require(at!=project.symbols.end(),"Storage owner disappeared");return *at;
    };
    ProjectEditor editor(load_project_snapshot(root));const auto before=editor.prepare_save("Before names").after_digest();
    require(function(editor.draft()).display_name=="Old readable name","The saved fixture lost its display name");
    const auto file=parse_names_list("address,name,current,ticked\n0x401000,_renamed,_switch,1\n");
    const auto plan=plan_names_list(editor.draft(),f.image,file,{},nullptr,true);
    require(apply_names_list(editor,plan,"Apply names",nullptr,&f.image),"Names did not apply");
    require(function(editor.draft()).name=="_renamed" && function(editor.draft()).display_name.empty(),"Rename left its old name or display name");
    require(detail::function_switch_storage_v2(editor.draft(),&f.image,"module",nullptr).size()==1,"Storage proof no longer verifies");
    const auto saved_names=commit_project_changes(editor.base(),editor.prepare_save("Save names"));editor.mark_saved(saved_names.snapshot);
    const auto reopened=load_project_snapshot(root);
    require(function(reopened.project()).name=="_renamed" && function(reopened.project()).display_name.empty(),"Saved rename did not reopen");
    require(detail::function_switch_storage_v2(reopened.project(),&f.image,"module",nullptr).size()==1,"Reopened storage proof no longer verifies");
    require(editor.undo() && function(editor.draft()).name=="_switch" && function(editor.draft()).display_name=="Old readable name"
        && editor.prepare_save("After Undo").after_digest()==before,"Undo lost a name, proof or another mapping record");
}
// One owner whose case body refers to data with no recorded size, outside the owner's storage.
Fixture unsized_data_fixture() {
    auto f=fixture(false,"",2);auto& p=f.project;
    const auto at=p.symbols[2].rva->value+1;
    auto bytes=original(f);testing::put32(bytes,0x200+at-0x1000,0x401800);replace_image(f,std::move(bytes));
    p.contributions.push_back({"data-storage","module","text",Rva{0x1800},32,SectionKind::ReadOnlyData,1});
    p.symbols.push_back({"used","used",{},"data-storage",Rva{0x1800},SymbolBinding::Local,SymbolKind::Data,{}});
    p.symbols.push_back({"unused","unused",{},"data-storage",Rva{0x1810},SymbolBinding::Local,SymbolKind::Data,{}});
    p.references.push_back({"used-field","allocation",Rva{at},RelocationKind::Dir32,"used",0,Rva{0x1800}});
    install(f);return f;
}
const std::vector<std::string>& proof_of(const Project& p) {
    for(const auto& t:p.extra_tables)for(const auto& r:t.rows)if(r[0]=="proof")return r;
    throw std::runtime_error("storage proof row lost");
}
// Only the digest may differ, and it must.
void require_renewed(const std::vector<std::string>& before,const std::vector<std::string>& after) {
    auto old=Json::parse(before[5]),now=Json::parse(after[5]);
    require(old["dependency_digest"]!=now["dependency_digest"],"the size left the stale digest");
    old.erase("dependency_digest");now.erase("dependency_digest");
    require(old==now && std::equal(before.begin(),before.begin()+5,after.begin()),"renewing the proof changed its relation");
}
void size_refresh_is_one_undo_step() {
    auto f=unsized_data_fixture();
    test::TempDir saved{"size-storage"};const auto root=saved.path()/"project";save_project_new(f.project,root);
    ProjectEditor editor(load_project_snapshot(root));
    const auto old=proof_of(editor.draft());const auto before=editor.prepare_save("Before size").after_digest();
    SymbolPatch patch;patch.size=std::uint64_t{8};
    const std::vector<Operation> operations{SymbolOperation{"used",EditMode::Update,patch}};
    rejects([&]{apply_operations(editor,operations,"Size without image");},"with the original image attached this edit can also prove the owner again");
    require(proof_of(editor.draft())==old,"a refused size changed the proof");
    require(apply_operations(editor,operations,"Size data",std::nullopt,&f.image).changed,"the size did not apply");
    const auto renewed=proof_of(editor.draft());require_renewed(old,renewed);
    const auto after=editor.prepare_save("After size").after_digest();
    require(editor.undo() && proof_of(editor.draft())==old && editor.prepare_save("Undone").after_digest()==before,"Undo did not restore the mapping");
    require(editor.redo() && proof_of(editor.draft())==renewed && editor.prepare_save("Redone").after_digest()==after,"Redo did not restore the mapping");
    // The GUI edits through this editor.
    detail::RevisionEditor revision(load_project_snapshot(root));
    require(revision.apply(operations,"Size data",std::nullopt,&f.image).changed && revision.prepare_save("After size").after_digest()==after,
        "the revision editor renewed the proof differently");
    require(revision.undo() && revision.prepare_save("Undone").after_digest()==before,"Undo in the revision editor did not restore the mapping");
    const auto result=commit_project_changes(editor.base(),editor.prepare_save("Save size"));editor.mark_saved(result.snapshot);
    require(detail::function_switch_storage_v2(load_project_snapshot(root).project(),&f.image,"module",nullptr).size()==1,"the saved proof does not verify");
}
void names_list_size_refresh_tests() {
    auto f=unsized_data_fixture();
    test::TempDir saved{"names-size-storage"};const auto root=saved.path()/"project";save_project_new(f.project,root);
    const auto apply=[&](std::string_view text,const PeImage* image) {
        ProjectEditor editor(load_project_snapshot(root));
        const auto plan=plan_names_list(editor.draft(),f.image,parse_names_list(text),{},nullptr,true);
        require(plan.counts.sizes_added==1,"the list adds no size");
        require(apply_names_list(editor,plan,"Apply names",nullptr,image),"the list did not apply");
        require(detail::function_switch_storage_v2(editor.draft(),&f.image,"module",nullptr).size()==1,"the proof does not verify");
        auto result=proof_of(editor.draft());
        require(editor.undo() && proof_of(editor.draft())==proof_of(f.project),"Undo did not restore the proof");
        return result;
    };
    const auto old=proof_of(f.project);
    constexpr std::string_view used="address,name,size,kind\n0x401800,used,8,data\n";
    require_renewed(old,apply(used,&f.image));
    rejects([&]{apply(used,nullptr);},"with the original image attached this edit can also prove the owner again");
    // A size and a rename that both reach the proof.
    require_renewed(old,apply("address,name,current,ticked,size,kind\n0x401000,_renamed,_switch,1,,function\n0x401800,used,,,8,data\n",&f.image));
    // A size no proof uses needs neither a new digest nor the image.
    constexpr std::string_view unused="address,name,size,kind\n0x401810,unused,8,data\n";
    require(apply(unused,&f.image)==old && apply(unused,nullptr)==old,"an unrelated size renewed the proof");
}
void record_sizes_say_how_to_renew_a_proof() {
    auto f=unsized_data_fixture();
    test::TempDir saved{"record-size-storage"};const auto root=saved.path()/"project";save_project_new(f.project,root);
    RecordSizeSummary summary;summary.profile="msvc6";
    summary.records={{"unused","??_R3Unused@@8",16,std::nullopt,RecordSizeStatus::Sized,{}},{"used","??_R3Used@@8",16,std::nullopt,RecordSizeStatus::Sized,{}}};
    ProjectEditor editor(load_project_snapshot(root));
    rejects([&]{apply_record_sizes(editor,f.image,summary);},"stale project dependency digest: evidence proof");
    rejects([&]{apply_record_sizes(editor,f.image,summary);},"with an edit request and the original image: ??_R3Used@@8.");
    require(proof_of(editor.draft())==proof_of(f.project),"refused record sizes changed the proof");
    // What the error says to do works.
    SymbolPatch patch;patch.size=std::uint64_t{16};
    require(apply_operations(editor,std::vector<Operation>{SymbolOperation{"used",EditMode::Update,patch}},"Size the record",std::nullopt,&f.image).changed,"the size did not apply");
    summary.records.pop_back();
    require(apply_record_sizes(editor,f.image,summary),"the remaining record was not sized");
}
void reproof_tests() {
    auto f=fixture(false,"",2);auto bytes=original(f);auto& p=f.project;
    const auto first_symbols=p.symbols;const auto first_refs=p.references;
    const auto first_allocation=p.contributions.front();
    const auto size=static_cast<std::size_t>(first_allocation.size);
    std::copy_n(bytes.begin()+0x200,size,bytes.begin()+0x400);
    auto second_allocation=first_allocation;second_allocation.id+="2";second_allocation.rva.value+=0x200;
    p.contributions.push_back(second_allocation);
    for(auto s:first_symbols) {
        s.id+="2";s.name+="2";s.contribution_id+="2";s.rva->value+=0x200;p.symbols.push_back(std::move(s));
    }
    for(auto r:first_refs) {
        r.id+="2";r.contribution_id+="2";r.source.value+=0x200;r.target_id+="2";r.observed_target->value+=0x200;
        testing::put32(bytes,0x200+r.source.value-0x1000,0x400000+r.observed_target->value);
        p.references.push_back(std::move(r));
    }
    // Both MOV EAX,imm32 case bodies refer to the same external literal.
    p.contributions.push_back({"literal-storage","module","text",Rva{0x1800},16,SectionKind::ReadOnlyData,1});
    p.symbols.push_back({"literal","literal",{},"literal-storage",Rva{0x1800},SymbolBinding::Local,SymbolKind::Data,4});
    for(unsigned i=0;i<2;++i) {
        const auto at=first_symbols[2].rva->value+1+i*0x200;
        testing::put32(bytes,0x200+at-0x1000,0x401800);
        p.references.push_back({"literal-ref"+std::to_string(i),i?"allocation2":"allocation",Rva{at},RelocationKind::Dir32,"literal",0,Rva{0x1800}});
    }
    replace_image(f,std::move(bytes));auto second=f.detail;
    const auto shift=[](Json& at){at=std::to_string(std::stoul(at.get<std::string>(),nullptr,0)+0x200);};
    shift(second["owner_rva"]);shift(second["storage_end"]);
    for(auto& code:second["code"])shift(code["rva"]);
    for(auto& table:second["tables"]) {
        table["symbol"]=table["symbol"].get<std::string>()+"2";shift(table["rva"]);
        for(auto& ref:table["dispatches"])ref=ref.get<std::string>()+"2";
    }
    const auto ready=preview(f);
    const auto ready2=prepare_function_switch_storage_v2(p,f.image,"function2",second.dump());
    p.extra_tables[1].rows={{"proof","function-owned-switch-storage-v2","function","source","1",ready},
        {"proof2","function-owned-switch-storage-v2","function2","source","1",ready2}};
    require(detail::function_switch_storage_v2(p,&f.image,"",nullptr).size()==2,"two-owner fixture invalid");
    {
        auto reviewed=p;
        testing::storage_compiler_patch(reviewed,0x1800,4,f.image.read(Rva{0x1800},4));
        const auto retain=[&](Project candidate,const PeImage& image) {
            candidate.image.sha256=image.sha256();
            // Fresh structural seals must not grant image-backed authority.
            for(auto& row:candidate.extra_tables[1].rows) {
                auto descriptor=Json::parse(row[5]);descriptor["image_sha256"]=image.sha256();
                detail::SwitchProofBudget budget;
                descriptor["dependency_digest"]=detail::switch_dependency_probe(candidate,row[2],descriptor.dump(),budget,false).digest;
                row[5]=descriptor.dump();
            }
            validate_structure(candidate);
            return ProjectReadView::retain(detail::ProjectReadAccess::revision(
                std::make_shared<const Project>(std::move(candidate))));
        };
        const auto good=retain(reviewed,f.image);
        diff::ProjectByteCache cache;
        require(bool(cache.capture(good,f.image)) && cache.work().storage_checks==1,
            "Valid two-owner compiler revision refused");
        auto broken_bytes=original(f);broken_bytes.at(0x400)=std::byte{0xcc};
        const auto broken_image=parse_pe(std::move(broken_bytes));
        const auto model=retain(reviewed,broken_image);
        require(detail::function_storage_layout(model,broken_image,"function").has_value(),
            "Unrelated invalid owner changed selected-owner proof");
        const auto proof_bytes=detail::capture_compiler_proof_bytes(model,broken_image);
        rejects([&]{detail::verify_function_storage_with_bytes(model,broken_image,proof_bytes,128u*1024*1024);},"function2 (evidence proof2)");
        rejects([&]{(void)cache.capture(model,broken_image);},"function2 (evidence proof2)");
        require(!cache.patches() && cache.work().storage_checks==2,
            "Invalid non-selected owner exposed a ready compiler capture");
        require(bool(cache.capture(good,f.image)) && cache.work().storage_checks==3,
            "Failed whole-roster proof retained positive validation or poisoned recovery");
        require(model.work_stats().legacy_materializations==0 && good.work_stats().legacy_materializations==0,
            "Whole-roster check flattened mapping");
    }
    const auto before=p;auto post=p;
    post.contributions.back().size=8;
    post.contributions.push_back({"literal-tail","module","text",Rva{0x1808},8,SectionKind::ReadOnlyData,1});
    // The literal's canonical owner changes, with identical geometry/bytes.
    post.contributions.back().rva=Rva{0x1800};post.contributions.back().size=8;
    post.contributions[2].rva=Rva{0x1808};post.symbols.back().contribution_id="literal-tail";
    std::vector<detail::SwitchReproofRoot> roots={{"function","proof",f.detail.dump()},{"function2","proof2",second.dump()}};
    const auto prove=[&](const Project& candidate,std::span<const detail::SwitchReproofRoot> chosen) {
        detail::SwitchProofBudget budget;return detail::reprove_switch_storage_v2(before,candidate,f.image,chosen,budget);
    };
    rejects([&]{detail::function_switch_storage_v2(post,&f.image,"",nullptr);},"stale project dependency");
    rejects([&]{prove(post,std::span(roots).first(1));},"not selected");
    auto result=prove(post,roots);
    require(result.updates.size()==2 && result.affected_evidence_ids==std::vector<StableId>({"proof","proof2"}),"incomplete affected closure");
    require(post.extra_tables[1].rows==before.extra_tables[1].rows,"reproof mutated input roots");
    for(const auto& update:result.updates)for(auto& row:post.extra_tables[1].rows)if(row[0]==update.evidence_id)row[5]=update.detail;
    require(detail::function_switch_storage_v2(post,&f.image,"",nullptr).size()==2,"canonical two-owner adoption failed");
    require(prove(before,roots).affected_evidence_ids.empty(),"unchanged roots marked affected");
    {auto bad=roots;bad[1].owner_id="function";rejects([&]{prove(before,bad);},"selected twice for rechecking");}
    {auto bad=roots;bad[0].evidence_id="proof2";rejects([&]{prove(before,bad);},"selected for rechecking disagree");}
    {auto bad=roots;bad.push_back(bad.front());rejects([&]{prove(before,bad);},"selected twice for rechecking");}
    {auto bad=roots;auto changed=f.detail;changed["code"][0]["rva"]="4097";bad[0].detail=changed.dump();
        rejects([&]{prove(before,bad);},"cannot change how the saved records depend on one another");}
    {auto bad=roots;bad[0].detail=ready;rejects([&]{prove(before,bad);},"empty dependency_digest");}
    {auto bad=before;bad.extra_tables[1].rows.pop_back();rejects([&]{prove(bad,roots);},"saved records to recheck");}
    {auto bad=before;bad.extra_tables[1].rows[1][5]="{}";rejects([&]{prove(bad,roots);});}
    {auto bad=before;bad.symbols[3].size=1;rejects([&]{prove(bad,roots);},"geometry");}
    {auto bad=before;bad.references[1].state=ReferenceState::Rejected;rejects([&]{prove(bad,roots);},"accepted");}
    {auto bad=before;bad.references.back().addend=1;bad.references.back().observed_target->value+=1;
        rejects([&]{prove(bad,roots);},"original/observed/intended");}
    {auto wrong=original(f);wrong[0x900]=std::byte{0x42};auto wrong_image=parse_pe(std::move(wrong));
        detail::SwitchProofBudget budget;
        rejects([&]{detail::reprove_switch_storage_v2(before,before,wrong_image,roots,budget);},"image identity");}
    {auto bad=roots;bad[0].detail="{\"dependency_digest\":\"\",\"dependency_digest\":\"\"}";
        rejects([&]{prove(before,bad);},"duplicate JSON key");}
    {detail::SwitchProofBudget budget;budget.staging=128u*1024*1024;
        try{detail::reprove_switch_storage_v2(before,before,f.image,roots,budget);throw std::runtime_error("reproof staging limit ignored");}
        catch(const detail::SwitchProofLimit&){} }
    {detail::SwitchProofBudget budget;budget.retained=64u*1024*1024;
        try{detail::reprove_switch_storage_v2(before,before,f.image,roots,budget);throw std::runtime_error("reproof retained limit ignored");}
        catch(const detail::SwitchProofLimit&){} }
    {detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget shared(budget);
        detail::SwitchProofBudget replacement;
        rejects([&]{detail::ScopedSwitchProofBudget nested(replacement);},"replace");
        NativeTaskControl other;
        rejects([&]{preview(f,&other);},"task control");}
    {
        detail::SwitchProofBudget budget;
        {detail::ScopedSwitchProofBudget shared(budget);
            detail::function_switch_storage_v2(before,&f.image,"",nullptr);const auto initial=budget.steps;
            const auto update=detail::reprove_switch_storage_v2(before,before,f.image,roots,budget);
            require(budget.steps>initial,"reproof reset invocation budget");const auto reproved=budget.steps;
            detail::function_switch_storage_v2(before,&f.image,"",nullptr);
            require(budget.steps>reproved && update.updates.size()==2,"final validation reset invocation budget");
            budget.steps=budget.aggregate_step_limit; // Spent: the allowance this model added is already in the limit.
            try{preview(f);throw std::runtime_error("shared aggregate limit ignored");}catch(const detail::SwitchProofLimit&){}
        }
        require(!preview(f).empty(),"budget scope leaked into legacy preview");
    }
    {
        std::stop_source stop;NativeTaskControl control{stop.get_token()};detail::SwitchProofBudget budget;budget.control=&control;
        detail::ScopedSwitchProofBudget shared(budget);
        require(detail::function_switch_storage_v2(before,&f.image,"",nullptr).size()==2,"null validator failed to inherit control");
        require(!preview(f).empty(),"null preparation failed to inherit control");
        NativeTaskControl foreign;
        rejects([&]{detail::function_switch_storage_v2(before,&f.image,"",&foreign);},"task control");
        stop.request_stop();
        try{detail::function_switch_storage_v2(before,&f.image,"",nullptr);throw std::runtime_error("ambient validator cancellation lost");}
        catch(const TaskCancelled&){}
        try{preview(f);throw std::runtime_error("ambient preparation cancellation lost");}catch(const TaskCancelled&){}
    }
    {
        std::stop_source stop;stop.request_stop();NativeTaskControl control{stop.get_token()};
        detail::SwitchProofBudget budget;budget.control=&control;
        try{detail::reprove_switch_storage_v2(before,before,f.image,roots,budget);throw std::runtime_error("reproof cancellation lost");}
        catch(const TaskCancelled&){}
    }
}
void reuse_tests() {
    auto f=fixture();install(f);
    detail::SwitchProofBudget budget;
    NativeTaskControl control;budget.control=&control;
    {
        detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget,f.image);
        auto first=detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);
        require(budget.reuse_misses==1 && budget.reuse_hits==0,"first proof was not a miss");
        first[0].function_id="changed returned value";first[0].tables.clear();
        const auto second=detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);
        require(budget.reuse_hits==1 && second[0].function_id=="function" && !second[0].tables.empty(),"completed proof borrowed mutable output");
        bool foreign_refused=false;
        std::thread foreign_thread([&]{
            try{detail::ScopedSwitchProofBudget foreign_scope(budget);}
            catch(const ValidationError&){foreign_refused=true;}
        });foreign_thread.join();
        require(foreign_refused && budget.reuse,"foreign thread entered or destroyed active proof cache");
        const auto before_image=budget.steps;
        control.progress=[](const NativeTaskProgress&){throw std::runtime_error("synthetic incomplete image proof");};
        bool exceptional=false;
        try{detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);}
        catch(const std::runtime_error& error){exceptional=std::string_view(error.what())=="synthetic incomplete image proof";}
        require(exceptional && budget.reuse_upgrades==1,"image proof exception was not propagated");
        control.progress={};
        require(detail::function_switch_storage_v2(f.project,&f.image,"",nullptr).size()==1 && budget.reuse_upgrades==2
            && budget.steps>before_image,"structural success bypassed image proof");
        detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);
        require(budget.reuse_hits==2,"completed image proof did not hit");
        auto changed=f.project;changed.modules[0].file="modules/changed.toml";
        const auto misses=budget.reuse_misses;
        detail::function_switch_storage_v2(changed,nullptr,"",nullptr);
        require(budget.reuse_misses==misses+1,"Module.file omitted from completed key");
        changed=f.project;std::reverse(changed.references.begin(),changed.references.end());
        detail::function_switch_storage_v2(changed,nullptr,"",nullptr);
        require(budget.reuse_misses==misses+2,"native order normalized for cache hit");
        changed=f.project;changed.extra_tables[1].rows[0][5]+=" ";
        const auto descriptor_misses=budget.reuse_misses;
        detail::function_switch_storage_v2(changed,nullptr,"",nullptr);
        require(budget.reuse_misses==descriptor_misses+1,"raw descriptor change crossed exact model states");
        changed=f.project;changed.extra_tables[1].rows[0][5]="{}";
        const auto hits=budget.reuse_hits;
        rejects([&]{detail::function_switch_storage_v2(changed,&f.image,"",nullptr);});
        require(budget.reuse_hits==hits,"changed descriptor reused completed proof");
        changed=f.project;changed.references.back().provenance="changed";
        const auto failed_misses=budget.reuse_misses;
        rejects([&]{detail::function_switch_storage_v2(changed,nullptr,"",nullptr);});
        rejects([&]{detail::function_switch_storage_v2(changed,nullptr,"",nullptr);});
        require(budget.reuse_misses==failed_misses+2,"failed proof became reusable");
        auto bytes=original(f);bytes.back()^=std::byte{1};const auto wrong=parse_pe(bytes);
        rejects([&]{detail::function_switch_storage_v2(f.project,&wrong,"",nullptr);},"image differs");
        NativeTaskControl foreign;
        rejects([&]{detail::function_switch_storage_v2(f.project,&f.image,"",&foreign);},"have different task controls");
        auto old=f.project;f.project.symbols.clear();
        rejects([&]{detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);});
        f.project=std::move(old);
        require(detail::function_switch_storage_v2(f.project,&f.image,"",nullptr).size()==1,"owned outcome depended on destroyed mutable model");
        std::stop_source stop;control.stop_token=stop.get_token();stop.request_stop();
        const auto cancelled_hits=budget.reuse_hits;
        try{detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);throw std::runtime_error("cache hit ignored cancellation");}
        catch(const TaskCancelled&){}
        require(budget.reuse_hits==cancelled_hits,"cancelled lookup consumed cached success");
    }
    require(!budget.reuse,"completed cache escaped invocation lifetime");
    control.stop_token={};
    {
        detail::ScopedSwitchProofBudget scope(budget);
        auto policy=detail::SwitchProofReusePolicy{};--policy.aggregate_steps;
        rejects([&]{detail::enable_switch_proof_reuse(budget,f.image,policy);},"settings differ from the service defaults");
        require(!budget.reuse,"changed limits created reusable state");
        detail::enable_switch_proof_reuse(budget,f.image);
        const auto misses=budget.reuse_misses;
        detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);
        require(budget.reuse_misses==misses+1,"new invocation reused old proof");
    }
}
void reuse_ownership_tests() {
    auto short_ids=fixture(false,"",256);install(short_ids);
    auto long_ids=fixture(false,"",256);
    for(std::size_t i=1;i<long_ids.project.references.size();++i)
        long_ids.project.references[i].id="native-slot-"+std::string(2000,'x')+"-"+std::to_string(i);
    install(long_ids);
    require(short_ids.project.extra_tables[1].rows[0][5].size()==long_ids.project.extra_tables[1].rows[0][5].size(),
        "ownership fixture changed descriptor length rather than native-expanded storage");
    const auto measure=[&](const Fixture& f) {
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget,f.image);
        const auto output=detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);
        require(output.size()==1 && output[0].tables[0].entry_ids.size()==256,"expanded cached slot identities lost");
        return budget.retained;
    };
    const auto short_bytes=measure(short_ids),long_bytes=measure(long_ids);
    require(long_bytes>short_bytes+256u*1900u*3u,"cache retention/copies did not scale with expanded native IDs");
    {
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget,long_ids.image);
        bool boundary=false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            if(phase.phase=="reuse.retain.begin") {
                require(budget.retained<64u*1024*1024-8192,"retention precharge would decrease ledger");
                budget.retained=64u*1024*1024-8192;boundary=true;
            }
        });
        try{detail::function_switch_storage_v2(long_ids.project,nullptr,"",nullptr);throw std::runtime_error("expanded retention ignored ceiling");}
        catch(const detail::SwitchProofLimit&){}
        require(boundary && budget.reuse_hits==0,"retention did not refuse at pre-allocation ownership boundary");
    }
    for(bool upgrade:{false,true}) {
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget,long_ids.image);
        detail::function_switch_storage_v2(long_ids.project,nullptr,"",nullptr);
        bool boundary=false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase) {
            if(phase.phase==(upgrade?"reuse.upgrade.copy.begin":"reuse.output.copy.begin"))boundary=true;
        });
        if(upgrade) {
            require(budget.staging<128u*1024*1024-8192,"upgrade precharge would decrease ledger");
            budget.staging=128u*1024*1024-8192;
        } else {
            require(budget.retained<64u*1024*1024-8192,"output precharge would decrease ledger");
            budget.retained=64u*1024*1024-8192;
        }
        try{detail::function_switch_storage_v2(long_ids.project,upgrade?&long_ids.image:nullptr,"",nullptr);
            throw std::runtime_error("expanded deep copy ignored ceiling");}
        catch(const detail::SwitchProofLimit&){}
        require(boundary && (upgrade?budget.reuse_upgrades==1:budget.reuse_hits==1),"deep copy did not refuse before allocation");
    }
    std::vector<FunctionSwitchStorage> legacy,cached;
    {
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        legacy=detail::function_switch_storage_v2(long_ids.project,&long_ids.image,"",nullptr);
        require(budget.key_builds==0 && !budget.reuse,"legacy move path enabled reuse");
    }
    {
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        detail::enable_switch_proof_reuse(budget,long_ids.image);
        cached=detail::function_switch_storage_v2(long_ids.project,&long_ids.image,"",nullptr);
        const auto hit=detail::function_switch_storage_v2(long_ids.project,&long_ids.image,"",nullptr);
        require(hit[0].tables[0].entry_ids==cached[0].tables[0].entry_ids,"owned return copy changed IDs");
    }
    require(legacy.size()==cached.size() && legacy[0].tables[0].entry_ids==cached[0].tables[0].entry_ids
        && legacy[0].dependency_digest==cached[0].dependency_digest && legacy[0].ranges.size()==cached[0].ranges.size(),
        "legacy move/cached copy parity differs");
    for(std::size_t i=0;i<legacy[0].ranges.size();++i) {
        const auto& a=legacy[0].ranges[i];const auto& b=cached[0].ranges[i];
        require(a.kind==b.kind && a.start==b.start && a.size==b.size && a.symbol_id==b.symbol_id && a.reference_ids==b.reference_ids,
            "legacy/cached range ownership differs");
    }
    std::cout<<"expanded ownership bytes short="<<short_bytes<<" long="<<long_bytes<<"; retention/upgrade/output ceilings and legacy move parity passed\n";
}
void supporting_selection_policy_tests() {
    auto f=fixture();install(f);
    const auto invoke=[&](bool reuse,const PeImage* image,std::string_view module,bool structural_first){
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);
        if(reuse)detail::enable_switch_proof_reuse(budget,f.image);
        std::size_t indexed=0,candidate_builds=0;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){
            if(value.phase=="dependency.auxiliary.allocate.begin")++indexed;
            if(value.phase=="reference.candidates.build.begin")++candidate_builds;});
        if(structural_first)detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);
        const auto result=detail::function_switch_storage_v2(f.project,image,module,nullptr);
        require(result.size()==1 && result[0].dependency_digest==Json::parse(f.project.extra_tables[1].rows[0][5])["dependency_digest"].get<std::string>(),
            "production scan/index path changed output digest");
        require(candidate_builds==0,"single-owner/cold/module/image path inherited candidate startup");
        require(indexed==(reuse && module.empty() && (!image || structural_first)?1u:0u),"production auxiliary selector disagrees with caller mode");
        if(!reuse || !module.empty())require(budget.key_builds==0,"non-reuse/module path enabled proof keys");
        if(reuse && image && structural_first)require(budget.reuse_upgrades==1,"warm image upgrade did not reuse completed structural facts");
    };
    invoke(false,nullptr,"",false);invoke(false,&f.image,"",false);
    invoke(true,&f.image,"module",false);invoke(true,&f.image,"",false);
    invoke(true,nullptr,"",false);invoke(true,&f.image,"",true);
    {detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);detail::enable_switch_proof_reuse(budget,f.image);
        std::size_t indexed=0;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(value.phase=="dependency.auxiliary.allocate.begin")++indexed;});
        require(!preview(f).empty(),"single-owner strict scan preparation failed");
        auto comparison=f.detail;comparison["contract"]="function-owned-comparison-storage-v1";comparison["version"]=1;
        comparison["uncertainties"]={{"index_domains","unproved"},{"indirect_calls",Json::array()}};
        require(!prepare_function_comparison_storage_v1(f.project,f.image,"function",comparison.dump()).empty(),"single-owner comparison scan failed");
        require(indexed==0 && budget.key_builds==0,"single-owner preparation inherited indexed startup");}
    for(bool completed_image:{false,true}){
        detail::SwitchProofBudget budget;detail::ScopedSwitchProofBudget scope(budget);detail::enable_switch_proof_reuse(budget,f.image);
        if(completed_image)detail::function_switch_storage_v2(f.project,&f.image,"",nullptr);
        std::size_t indexed=0;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(value.phase=="dependency.auxiliary.allocate.begin")++indexed;});
        const std::vector<detail::SwitchReproofRoot> selected={{"function","proof",f.detail.dump()}};
        const auto result=detail::reprove_switch_storage_v2(f.project,f.project,f.image,selected,budget);
        require(result.updates.size()==1 && result.affected_evidence_ids.empty(),"closure selector changed untouched-root results");
        require(indexed==(completed_image?1u:0u),"POST closure indexed without exact completed BEFORE image proof");
    }
    std::cout<<"production supporting selector parity passed: non-reuse/module/cold image/single-owner scans; reusable structural/warm image/completed-before closure\n";
}
// A storage proof on a model far bigger than the function it proves. Each unrelated row may cost a little
// once, but the proof may not refuse because the rest of the project is large.
void large_model_tests() {
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996) // getenv: the test only reads its own setting.
#endif
    const char* target_scale = std::getenv("DIFFZILLA_TARGET_SCALE");
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    for (const std::size_t rows : {std::size_t{300000}, std::size_t(target_scale ? 4000000 : 0)}) {
        if (!rows) continue;
        auto f=fixture();
        f.project.sections.push_back({"pad",".pad",Rva{0x100000},0x10000000});
        f.project.modules.push_back({"padding","padding","padding.obj",{}});
        f.project.contributions.push_back({"pad","padding","pad",Rva{0x100000},0x10000000,SectionKind::Data,1});
        f.project.symbols.reserve(f.project.symbols.size()+rows);
        f.project.references.reserve(f.project.references.size()+rows);
        for(std::size_t i=0;i<rows;++i){
            const auto at=Rva{static_cast<std::uint32_t>(0x100000+16*i)};
            f.project.symbols.push_back({"pad-s"+std::to_string(i),"_pad"+std::to_string(i),{},"pad",at,SymbolBinding::Local,SymbolKind::Data,8});
            const auto next=Rva{static_cast<std::uint32_t>(0x100000+16*((i+1)%rows))};
            f.project.references.push_back({"pad-r"+std::to_string(i),"pad",at,RelocationKind::Dir32,"pad-s"+std::to_string((i+1)%rows),0,next});
        }
        try{require(install(f).size()==1,"large model lost the proof");}
        catch(const std::exception& e){throw std::runtime_error("a proof on a model with "+std::to_string(rows)+" more symbols and references: "+e.what());}
    }
}
// The comparison reads one owner at a time. On a large mapping the indexes over the whole model must be
// charged to the read, not to the owner, or every switch owner loses its row while the preview succeeds.
void large_model_comparison_read_matches_the_preview() {
    auto f=fixture();
    // Enough rows that scanning them for one owner exceeds the owner's step limit of 262,144.
    constexpr std::size_t rows=150000;
    f.project.sections.push_back({"pad",".pad",Rva{0x100000},0x10000000});
    f.project.modules.push_back({"padding","padding","padding.obj",{}});
    f.project.contributions.push_back({"pad","padding","pad",Rva{0x100000},0x10000000,SectionKind::Data,1});
    f.project.symbols.reserve(f.project.symbols.size()+rows);
    f.project.references.reserve(f.project.references.size()+rows);
    for(std::size_t i=0;i<rows;++i){
        const auto at=Rva{static_cast<std::uint32_t>(0x100000+16*i)};
        f.project.symbols.push_back({"pad-s"+std::to_string(i),"_pad"+std::to_string(i),{},"pad",at,SymbolBinding::Local,SymbolKind::Data,8});
        const auto next=Rva{static_cast<std::uint32_t>(0x100000+16*((i+1)%rows))};
        f.project.references.push_back({"pad-r"+std::to_string(i),"pad",at,RelocationKind::Dir32,"pad-s"+std::to_string((i+1)%rows),0,next});
    }
    const auto ready=preview(f);
    const auto stored=Json::parse(ready).at("dependency_digest").get<std::string>();
    f.project.extra_tables[1].rows={{"proof","function-owned-switch-storage-v2","function","source","1",ready}};
    const auto model=ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(f.project)));
    std::set<StableId,std::less<>> named;
    std::optional<FunctionSwitchStorage> layout;
    try{layout=detail::function_storage_layout(model,f.image,"function",nullptr,nullptr,&named);}
    catch(const std::exception& e){throw std::runtime_error(std::string("the comparison read of a small owner in a large mapping: ")+e.what());}
    require(layout && layout->dependency_digest==stored,"The comparison read disagrees with the preview");
    require(named.contains("function") && named.contains("table") && !named.contains("pad-s0"),
        "The comparison read framed other symbols than the owner's");
    detail::FunctionStorageReads reads(model,f.image);
    const auto owner=reads.owner("function");
    require(owner && owner->dependency_digest==stored,"The comparison owner read lost the relation");
    const auto member=reads.member("table");
    require(member && member->function_id=="function" && member->dependency_digest==stored,
        "The comparison member read lost the relation");
}
void compact_native_index_tests() {
    auto f=fixture(false,"",2);auto& p=f.project;
    std::vector<std::string> native_ids;
    for(unsigned i=0;i<80;++i)native_ids.push_back(std::string(64,'a')+std::to_string(i));
    native_ids.push_back("\xc3\xa9-native");native_ids.push_back(std::string("raw\0ID",6));
    for(unsigned i=0;i<20;++i){
        const auto id="external-"+std::to_string(i);
        p.contributions.push_back({id,"module","text",Rva{0x1800+4*i},4,SectionKind::ReadOnlyData,1});
        p.sections.push_back({id,"external",Rva{0x3000+4*i},0x3004+4*i});
    }
    for(std::size_t i=0;i<native_ids.size();++i){
        p.symbols.push_back({native_ids[i],"unrelated",{},"external-0",i%3?std::optional<Rva>{}:Rva{0x1800},SymbolBinding::Local,SymbolKind::Data,{}});
        const auto target=i%4==0?"anchor:external-0":i%4==1?native_ids[i]:i%4==2?"missing-target":"function-without-address";
        p.references.push_back({native_ids[i],"external-0",Rva{0x1a00+static_cast<std::uint32_t>(i/2)*4},RelocationKind::Dir32,
            target,i%2?-1:1,{},ReferenceState::Unresolved});
    }
    p.symbols.push_back({"function-without-address","absent",{},"external-0",{},SymbolBinding::External,SymbolKind::Function,{}});
    const auto probe=[&](const Project& project,bool old){detail::SwitchProofBudget budget;
        return detail::switch_dependency_probe(project,"function",f.detail.dump(),budget,old);};
    const auto old=probe(p,true),compact=probe(p,false);
    require(old.framed_bytes==compact.framed_bytes && compact.digest==sha256(old.framed_bytes),"compact native index changed persisted dependency bytes");
    auto reversed=p;std::reverse(reversed.symbols.begin(),reversed.symbols.end());std::reverse(reversed.contributions.begin(),reversed.contributions.end());
    std::reverse(reversed.sections.begin(),reversed.sections.end());std::reverse(reversed.references.begin(),reversed.references.end());
    require(probe(reversed,true).framed_bytes==compact.framed_bytes && probe(reversed,false).framed_bytes==compact.framed_bytes,
        "compact native ID/source order depends on input roster order");
    const auto error=[&](const Project& project,bool old){try{probe(project,old);return std::string{};}
        catch(const ValidationError& e){return std::string(e.what());}};
    for(unsigned family=0;family<4;++family){auto bad=p;
        if(family==0)bad.symbols.push_back(bad.symbols.back());
        if(family==1)bad.contributions.push_back(bad.contributions.back());
        if(family==2)bad.sections.push_back(bad.sections.back());
        if(family==3)bad.references.push_back(bad.references.back());
        const auto original=error(bad,true),actual=error(bad,false);
        require(!actual.empty() && actual==original && actual.find("duplicate mapping")!=actual.npos,"compact duplicate-ID rejection differs from old map");
    }
    for(unsigned missing=0;missing<6;++missing){auto bad=p;
        if(missing==0)std::erase_if(bad.symbols,[](const auto& row){return row.id=="function";});
        if(missing==1)std::erase_if(bad.contributions,[](const auto& row){return row.id=="allocation";});
        if(missing==2)std::erase_if(bad.sections,[](const auto& row){return row.id=="text";});
        if(missing==3)std::erase_if(bad.references,[](const auto& row){return row.id=="dispatch";});
        if(missing==4)for(auto& ref:bad.references)if(ref.id=="dispatch")ref.target_id="anchor:missing";
        if(missing==5)for(auto& symbol:bad.symbols)if(symbol.id=="function")symbol.rva.reset();
        const auto original=error(bad,true),actual=error(bad,false);
        require(!actual.empty() && actual==original,"compact missing/absent native dependency rejection differs");
    }
    for(auto phase:{"native index ID comparison","native index source comparison","native index lookup"}){
        detail::SwitchProofBudget budget;std::stop_source stop;NativeTaskControl control{stop.get_token()};budget.control=&control;
        bool reached=false,constructed=false;std::size_t events=0;
        control.progress=[&](const NativeTaskProgress& progress){if(progress.phase==phase && ++events==(std::string_view(phase)=="native index ID comparison"?2u:1u)){
            reached=true;stop.request_stop();}};
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(value.phase=="native.index.complete")constructed=true;});
        try{detail::switch_dependency_probe(p,"function",f.detail.dump(),budget,false);throw std::runtime_error("compact native operation ignored cancellation");}
        catch(const TaskCancelled&){}
        require(reached && (std::string_view(phase)!="native index lookup" || constructed) && p.symbols[0].id=="function"
            && p.extra_tables[1].rows.empty(),"compact native cancellation lost or changed input");
    }
    for(auto phase:{"native.index.fixed.begin","native.index.allocate.begin","native.index.source.allocate.begin","native.index.sort.workspace.begin"}){
        // The ceiling grows a little with the model, so fill to whatever it is when the phase begins.
        detail::SwitchProofBudget budget;bool reached=false;std::size_t ceiling=0;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(!reached && value.phase==phase){
            ceiling=budget.staging_admission();budget.memory(ceiling-1-budget.staging);reached=true;}});
        try{detail::switch_dependency_probe(p,"function",f.detail.dump(),budget,false);throw std::runtime_error("compact native preallocation ignored ceiling");}
        catch(const detail::SwitchProofLimit&){}
        require(reached && budget.staging==ceiling-1,"compact allocation was charged after refusal or decreased ledger");
    }
    std::size_t native_staging=0;bool auxiliary=false;
    {detail::SwitchProofBudget budget;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){
        if(value.phase=="native.index.complete"){require(value.steps==0,"native construction changed reviewed work-unit policy");native_staging=value.staging;}
        if(value.phase=="dependency.auxiliary.allocate.begin")auxiliary=true;});
        detail::switch_dependency_probe(p,"function",f.detail.dump(),budget,false);
        require(auxiliary && budget.steps>=p.symbols.size()+p.references.size()+2,"compact native index removed auxiliary/downstream debits");}
    auto long_ids=p;
    for(auto& symbol:long_ids.symbols)if(symbol.id.starts_with(std::string(64,'a'))){
        const auto old_id=symbol.id;symbol.id=std::string(2000,'a')+symbol.id.substr(64);
        for(auto& ref:long_ids.references)if(ref.target_id==old_id)ref.target_id=symbol.id;
    }
    {detail::SwitchProofBudget budget;std::size_t owned=0;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){
        if(value.phase=="native.index.complete")owned=value.staging;});
        detail::switch_dependency_probe(long_ids,"function",f.detail.dump(),budget,false);
        require(owned==native_staging,"compact native arrays unexpectedly copied ID strings");}
    // The aggregate allowance grows with the model, so a spent one is set past anything this model adds.
    constexpr std::size_t spent=std::size_t{1}<<40;
    for(bool aggregate:{false,true}){detail::SwitchProofBudget budget;
        if(aggregate)budget.steps=spent;else budget.owner_steps=262144;
        try{detail::switch_dependency_probe(p,"function",f.detail.dump(),budget,false);throw std::runtime_error("compact native path bypassed proof step ceiling");}
        catch(const detail::SwitchProofLimit&){}
        require(aggregate?budget.steps==spent:budget.owner_steps==262144,"compact native path reset an existing step counter");}
    std::cout<<"compact native index old-map differentials passed: ID/source/range/anchor/missing/duplicate/raw/absent order; native staging="<<native_staging
        <<"; cancellation/preallocation/debit/borrowed-ID checks passed\n";
}
void dependency_resource_tests() {
    std::size_t framing_cases=0;
    std::vector<std::string> fields={"",std::string("a\0b",3),"\xc3\xa9\xe6\xbc\xa2", "-2147483648","absent","0"};
    for(std::size_t length=0;length<=130;++length)fields.push_back(std::string(length,'x'));
    for(auto length:{999u,1000u,4095u,4096u})fields.push_back(std::string(length,'y'));
    for(const auto& field:fields) {
        detail::SwitchProofBudget budget;std::vector<std::string> one={field};
        const auto result=detail::switch_dependency_frame_probe(one,budget);
        const auto expected=std::to_string(field.size())+":"+field;
        require(result.framed_bytes==expected && result.digest==sha256(expected),"persisted decimal/raw framing or SHA boundary differs");++framing_cases;
    }
    {detail::SwitchProofBudget budget;const auto result=detail::switch_dependency_frame_probe(fields,budget);
        std::string expected;for(const auto& field:fields)expected+=std::to_string(field.size())+":"+field;
        require(result.framed_bytes==expected && result.digest==sha256(expected),"combined dependency frame stream differs");}
    for(bool comparison:{false,true})for(bool negative:{false,true}) {
        auto f=fixture();
        if(negative){f.project.symbols[1].rva->value+=4;*f.project.symbols[1].size-=4;
            for(auto& ref:f.project.references)if(ref.target_id=="table")ref.addend-=4;}
        f.project.references[0].observed_target.reset();f.project.symbols[0].provenance="source:1";
        f.project.symbols[0].display_name=std::string("raw\0name",8);
        f.project.extra_tables[1].rows={{"z","native-fact","function","source","1",std::string("a\0b",3)},
            {"a","native-fact","case","source","2","\xc3\xa9"},{"a","native-fact","case","source","2","\xc3\xa9"}};
        f.project.extra_tables.push_back({"aliases/raw.csv",{"id","symbol","name","source","record"},
            {{"z","table","raw alias","source","2"},{"a","function","","source","1"}}});
        if(comparison){f.detail["contract"]="function-owned-comparison-storage-v1";f.detail["version"]=1;
            f.detail["uncertainties"]={{"index_domains","unproved"},{"indirect_calls",Json::array()}};}
        detail::SwitchProofBudget indexed_budget,scan_budget;
        const auto indexed=detail::switch_dependency_probe(f.project,"function",f.detail.dump(),indexed_budget,false);
        const auto scanned=detail::switch_dependency_probe(f.project,"function",f.detail.dump(),scan_budget,true);
        require(indexed.framed_bytes==scanned.framed_bytes && indexed.digest==scanned.digest
            && indexed.digest==sha256(scanned.framed_bytes),"strict/comparison old-buffer/indexed digest differs");
        std::reverse(f.project.extra_tables.begin(),f.project.extra_tables.end());
        for(auto& table:f.project.extra_tables)std::reverse(table.rows.begin(),table.rows.end());
        detail::SwitchProofBudget reordered_budget;
        const auto reordered=detail::switch_dependency_probe(f.project,"function",f.detail.dump(),reordered_budget,false);
        require(reordered.framed_bytes==indexed.framed_bytes,"dependency selected-row lexical order changed");
        const auto ready=comparison?prepare_function_comparison_storage_v1(f.project,f.image,"function",f.detail.dump()):preview(f);
        require(Json::parse(ready)["dependency_digest"]==scanned.digest,"production output differs from old scan/buffer oracle");
    }
    auto f=fixture();auto& p=f.project;
    // This is a selector unit fixture, not an attempted classification proof.
    // The production global classification validator is still exercised unchanged
    // by integration tests; here both selector algorithms see identical raw rows.
    p.symbols.push_back({"dispatch","same spelling",{},"allocation",{},SymbolBinding::Local,SymbolKind::Data,{}});
    p.extra_tables[1].rows={{"e0","native","function","source","1","raw"},
        {"e1","reference-source-classification-v1","dispatch","source","2","raw classification"},
        {"e2","reference-source-classification-v1",p.references.back().id,"source","3","raw classification"},
        {"e3","native",p.references.back().id,"missing-unselected","4","not selected by reference"},
        {"e4","function-owned-switch-storage-v2","function","missing-unselected","5","excluded"},
        {"malformed","native"}};
    p.extra_tables.push_back({"aliases/raw.csv",{"id","symbol","name","source","record"},
        {{"a","function",std::string("x\0y",3),"source","1"},{"a","function",std::string("x\0y",3),"source","1"},
         {"ignored","unknown","","missing-unselected","0"}}});
    const std::set<StableId> symbols={"function","dispatch"},refs={"dispatch",p.references.back().id};
    const auto selection=[&](const Project& project,bool scan){detail::SwitchProofBudget budget;
        return detail::switch_auxiliary_selection_probe(project,symbols,refs,{},budget,scan);};
    const auto old=selection(p,true),indexed=selection(p,false);
    require(old.framed_bytes==indexed.framed_bytes && indexed.digest==sha256(old.framed_bytes),"classification/alias multiplicity selector differs");
    auto shuffled=p;std::reverse(shuffled.extra_tables.begin(),shuffled.extra_tables.end());
    for(auto& table:shuffled.extra_tables)std::reverse(table.rows.begin(),table.rows.end());
    require(selection(shuffled,false).framed_bytes==old.framed_bytes,"auxiliary raw-order query changed digest order");
    for(bool duplicate:{false,true}) {
        auto bad=p;if(duplicate)bad.extra_tables[0].rows.push_back(bad.extra_tables[0].rows[0]);else bad.extra_tables[0].rows.clear();
        for(bool scan:{false,true})rejects([&]{selection(bad,scan);},duplicate?"duplicate supporting source":"missing supporting provenance source");
    }
    for(auto phase:{"dependency.hash.allocate.begin","dependency.auxiliary.allocate.begin"}) {
        // The ceiling grows a little with the model, so fill to whatever it is when the phase begins.
        auto valid=fixture();detail::SwitchProofBudget budget;bool boundary=false;std::size_t ceiling=0;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(value.phase==phase){
            ceiling=budget.staging_admission();budget.staging=ceiling-1;boundary=true;}});
        try{detail::switch_dependency_probe(valid.project,"function",valid.detail.dump(),budget,false);
            throw std::runtime_error("new dependency allocation ignored ceiling");}catch(const detail::SwitchProofLimit&){}
        require(boundary && budget.staging==ceiling-1,"new dependency allocation charged after refusal or reset ledger");
    }
    for(auto phase:{"dependency.hash.allocate.begin","dependency.auxiliary.allocate.begin"}) {
        auto valid=fixture();std::stop_source stop;NativeTaskControl control{stop.get_token()};detail::SwitchProofBudget budget;budget.control=&control;bool reached=false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& value){if(value.phase==phase){reached=true;stop.request_stop();}});
        try{detail::switch_dependency_probe(valid.project,"function",valid.detail.dump(),budget,false);
            throw std::runtime_error("dependency allocation lost cancellation");}catch(const TaskCancelled&){}
        require(reached && valid.project.extra_tables[1].rows.empty(),"cancelled dependency changed input");
    }
    {
        // Canonical metadata and reverse postings must fit the unchanged owner
        // ceiling without paying for a comparison sort of already monotone rows.
        auto large=fixture().project;
        constexpr std::size_t count=48000;
        auto& rows=large.extra_tables[1].rows;rows.reserve(count);
        for(std::size_t i=0;i<count;++i)
            rows.push_back({"sorted-evidence-"+std::to_string(100000+i),"analysis","function","source","1","related"});
        std::string canonical;
        for(bool reverse:{false,true}) {
            if(reverse)std::reverse(rows.begin(),rows.end());
            detail::SwitchProofBudget budget;
            const auto result=detail::switch_auxiliary_selection_probe(large,{"function"},{},{},budget,true);
            require(budget.owner_steps>=2*count-1 && budget.owner_steps<3*count,
                "monotone supporting-row work must be charged and linear");
            require(result.digest==sha256(result.framed_bytes),"monotone row streaming digest differs from independent buffer");
            if(reverse)require(result.framed_bytes==canonical,"reverse supporting rows changed canonical proof bytes");
            else canonical=result.framed_bytes;
            std::cout<<"monotone supporting rows: count="<<count<<" reversed="<<reverse<<" steps="<<budget.owner_steps<<'\n';
        }
        std::stop_source stop;NativeTaskControl control{stop.get_token()};
        detail::SwitchProofBudget budget;budget.control=&control;bool reached=false;
        const auto first=rows.front()[0],last=rows.back()[0];
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& phase){
            if(phase.phase=="dependency.supporting.order.begin"){reached=true;stop.request_stop();}
        });
        try {
            (void)detail::switch_auxiliary_selection_probe(large,{"function"},{},{},budget,true);
            throw std::runtime_error("supporting-row ordering ignored cancellation");
        } catch(const TaskCancelled&) {}
        require(reached && rows.front()[0]==first && rows.back()[0]==last,"cancelled supporting-row ordering changed native input");
    }
    std::cout<<"dependency resource differentials passed: "<<framing_cases<<" framing cases; strict/comparison/negative/absent; raw rows/classification/duplicates/sources; allocation ceilings/cancellation\n";
}
std::optional<std::uint32_t> reference_oracle_anchor(const Project& p,const ProjectReference& ref) {
    if(ref.target_id.starts_with("anchor:")) {
        for(const auto& c:p.contributions)if(c.id==ref.target_id.substr(7))return c.rva.value;
    } else for(const auto& s:p.symbols)if(s.id==ref.target_id)return s.rva?std::optional<std::uint32_t>{s.rva->value}:std::nullopt;
    return {};
}
std::vector<std::uint32_t> reference_scan_oracle(const Project& p,std::uint64_t start,std::uint64_t end,
    const std::set<StableId>& identities,std::string_view owner,bool dependency) {
    std::vector<std::uint32_t> selected;
    for(std::size_t i=0;i<p.references.size();++i) {
        const auto& ref=p.references[i];const auto source=std::uint64_t(ref.source.value);
        bool relevant=source<end && (source>=start || 4>start-source);
        relevant|=identities.contains(ref.target_id) || (dependency && ref.target_id==owner);
        relevant|=ref.observed_target && ref.observed_target->value>=start && ref.observed_target->value<end;
        if(const auto anchor=reference_oracle_anchor(p,ref)) {
            // The native field is int64 even though admitted addends fit signed32.
            // These inequalities avoid undefined arithmetic on malformed extremes.
            if(ref.addend>=-std::int64_t(*anchor) && ref.addend<=std::int64_t(UINT32_MAX)-*anchor) {
                const auto target=std::uint64_t(std::int64_t(*anchor)+ref.addend);
                relevant|=target>=(dependency?start:start+1) && target<end;
            }
        }
        if(relevant)selected.push_back(static_cast<std::uint32_t>(i));
    }
    if(dependency)std::ranges::sort(selected,[&](auto a,auto b){return std::string_view(p.references[a].id)<std::string_view(p.references[b].id);});
    return selected;
}
void reference_candidate_selection_tests() {
    auto f=fixture();auto p=f.project;
    p.contributions.push_back({"zero","module","text",Rva{0},4,SectionKind::ReadOnlyData,1});
    p.contributions.push_back({"high","module","text",Rva{UINT32_MAX},1,SectionKind::ReadOnlyData,1});
    p.symbols.push_back({"absent","absent",{},"zero",{},SymbolBinding::Local,SymbolKind::Data,{}});
    p.symbols.push_back({"zero","zero",{},"zero",Rva{0},SymbolBinding::Local,SymbolKind::Data,4});
    p.symbols.push_back({"high","high",{},"high",Rva{UINT32_MAX},SymbolBinding::Local,SymbolKind::Data,1});
    p.symbols.push_back({"anchor:allocation","raw prefix symbol",{},"zero",{},SymbolBinding::Local,SymbolKind::Data,{}});
    const std::set<StableId> identities={"table","anchor:allocation"};
    const std::array<std::uint32_t,15> addresses={0,0xffc,0xffd,0xfff,0x1000,0x1001,0x103f,0x1040,
        0xfffc,0xffff,0x10000,0x10001,UINT32_MAX-3,UINT32_MAX-1,UINT32_MAX};
    std::size_t serial=0;
    for(const auto at:addresses)for(const auto state:{ReferenceState::Accepted,ReferenceState::Unresolved,ReferenceState::Rejected}) {
        const auto id="candidate-"+std::to_string(1000-serial++);
        p.references.push_back({id,"foreign",Rva{at},serial%2?RelocationKind::Dir32:RelocationKind::Rel32,
            serial%3==0?"missing":serial%3==1?"absent":"zero",serial%3==2?std::int64_t(at):0,{},state});
        auto ref=p.references.back();ref.id+="-observed";ref.source=Rva{0x30000};ref.observed_target=Rva{at};p.references.push_back(ref);
        ref.id+="-resolved";ref.observed_target.reset();ref.target_id="anchor:zero";ref.addend=at;p.references.push_back(ref);
    }
    for(const auto target:{"table","function","anchor:allocation","missing","absent","anchor:missing"})
        for(const auto addend:{INT64_MIN,std::int64_t(INT32_MIN),std::int64_t(-1),std::int64_t(0),std::int64_t(1),
            std::int64_t(INT32_MAX),std::int64_t(1)<<40,INT64_MAX})
            p.references.push_back({"wide-"+std::to_string(serial++),"foreign",Rva{0x50000},RelocationKind::Dir32,target,addend,{}});
    std::size_t cases=0;
    for(bool reverse:{false,true}) {
        if(reverse)std::reverse(p.references.begin(),p.references.end());
        for(const auto [start,end]:{std::pair<std::uint64_t,std::uint64_t>{0x1000,0x1040},{0xfffe,0x10002},
                {0,1},{UINT32_MAX-2,std::uint64_t(UINT32_MAX)+1},{0,std::uint64_t(UINT32_MAX)+1}})
            for(bool dependency:{false,true})for(bool wrap:{false,true}) {
                detail::SwitchProofBudget budget;
                const auto actual=detail::switch_reference_selection_probe(p,start,end,identities,"function",dependency,budget,wrap);
                const auto expected=reference_scan_oracle(p,start,end,identities,"function",dependency);
                require(actual.indexed && actual.ordinals==expected,"candidate union/order differs from independent full scan");
                std::size_t work=65536+p.symbols.size()+p.references.size();
                for(const auto& ref:p.references) {
                    work+=ref.observed_target.has_value();
                    const auto anchor=reference_oracle_anchor(p,ref);
                    work+=anchor && ref.addend>=-std::int64_t(*anchor) && ref.addend<=std::int64_t(UINT32_MAX)-*anchor;
                    work+=std::ranges::any_of(p.symbols,[&](const auto& s){return s.id==ref.target_id;});
                }
                require(actual.construction_steps==work && actual.query_steps>expected.size(),"candidate performed-work counters do not reconcile");
                require(budget.steps==work+actual.query_steps && budget.owner_steps==budget.steps,"candidate selector reset or discounted work");
                require(actual.staging_bytes>=524288+20*p.references.size()+4*p.symbols.size()
                    && actual.staging_bytes<525312+20*p.references.size()+4*p.symbols.size(),"candidate allocation accounting geometry differs");
                ++cases;
            }
    }
    const auto measure=[&](const Project& project){detail::SwitchProofBudget b;
        return detail::switch_reference_selection_probe(project,0x1000,0x1040,identities,"function",false,b);};
    auto plus=p;plus.references.push_back({"far-extra","foreign",Rva{0x90000},RelocationKind::Dir32,"missing",0,{}});
    require(measure(plus).staging_bytes==measure(p).staging_bytes+20,"candidate arrays do not charge exact extra ordinal capacity");
    plus=p;plus.symbols.push_back({"far-symbol","far",{},"zero",{},SymbolBinding::Local,SymbolKind::Data,{}});
    require(measure(plus).staging_bytes==measure(p).staging_bytes+4,"candidate target-head capacity not charged");
    for(const auto [start,end]:{std::pair<std::uint64_t,std::uint64_t>{0,0},{2,1},{UINT32_MAX,std::uint64_t(UINT32_MAX)+2}}) {
        detail::SwitchProofBudget b;rejects([&]{detail::switch_reference_selection_probe(p,start,end,identities,"function",false,b);},"RVA domain");
    }
    std::cout<<"reference candidate independent selector/order/arithmetic/domain/epoch/capacity cases="<<cases<<" passed\n";
}
std::string reference_tail_error_oracle(const Project& p,const FunctionSwitchStorage& storage) {
    const std::uint64_t start=storage.start.value,end=storage.storage_end;
    std::set<StableId> identities(storage.internal_symbol_ids.begin(),storage.internal_symbol_ids.end()),fields;
    for(const auto& t:storage.tables){fields.insert(t.entry_ids.begin(),t.entry_ids.end());fields.insert(t.dispatch_ids.begin(),t.dispatch_ids.end());}
    for(const auto& span:storage.ranges)fields.insert(span.reference_ids.begin(),span.reference_ids.end());
    const auto contains4=[](const auto& span,std::uint64_t at){return at>=span.start.value && 4<=span.size && at-span.start.value<=span.size-4;};
    for(const auto& ref:p.references) {
        const bool source=ref.source.value<end && (ref.source.value>=start || 4>std::uint64_t(start)-ref.source.value);
        if(source) {
            const auto range=std::ranges::find_if(storage.ranges,[&](const auto& r){return contains4(r,ref.source.value);});
            if(range==storage.ranges.end())return "reference crosses typed range boundary";
            if(range->kind!=FunctionStorageRangeKind::Executable && !(fields.contains(ref.id) && range->kind==FunctionStorageRangeKind::Pointer))
                return "extra field in selector/padding/storage";
        }
        if(identities.contains(ref.target_id) && !fields.contains(ref.id))return "unreviewed incoming storage reference";
        const bool observed=ref.observed_target && ref.observed_target->value>=start && ref.observed_target->value<end;
        const auto anchor=reference_oracle_anchor(p,ref);
        if(!anchor){if(observed)return "unresolved observed incoming owner reference";continue;}
        const bool valid=ref.addend>=-std::int64_t(*anchor) && ref.addend<=std::int64_t(UINT32_MAX)-*anchor;
        if(!valid){if(observed || source)return "invalid relevant reference target";continue;}
        const auto target=std::uint64_t(std::int64_t(*anchor)+ref.addend);
        if(observed && ref.observed_target->value!=target)return "observed/intended incoming closure differs";
        if(target>start && target<end) {
            const bool own=ref.contribution_id==storage.contribution_id && std::ranges::any_of(storage.ranges,[&](const auto& r){
                return r.kind==FunctionStorageRangeKind::Executable && contains4(r,ref.source.value);});
            if(!fields.contains(ref.id) && !own)return "alternate incoming entry into owner interior";
        }
    }
    return {};
}
void reference_candidate_proof_tests() {
    std::size_t frames=0,errors=0;
    for(bool comparison:{false,true}) {
        auto f=fixture();const auto storage=install(f).front();f.project.extra_tables[1].rows.clear();
        if(comparison){f.detail["contract"]="function-owned-comparison-storage-v1";f.detail["version"]=1;
            f.detail["uncertainties"]={{"index_domains","unproved"},{"indirect_calls",Json::array()}};}
        auto valid=f.project;
        valid.contributions.push_back({"far","module","text",Rva{0x20000},0x10000,SectionKind::ReadOnlyData,1});
        valid.symbols.push_back({"far","far",{},"far",Rva{0x20000},SymbolBinding::Local,SymbolKind::Data,4});
        for(unsigned i=0;i<700;++i)valid.references.push_back({"far-"+std::to_string(1000-i),"far",Rva{0x21000+4*i},
            i%2?RelocationKind::Dir32:RelocationKind::Rel32,i%3?"far":"missing",i%3?0:INT32_MIN,{},
            i%3==0?ReferenceState::Rejected:i%3==1?ReferenceState::Unresolved:ReferenceState::Accepted});
        const auto probe=[&](const Project& p,bool indexed){detail::SwitchProofBudget b;
            return detail::switch_dependency_probe(p,"function",f.detail.dump(),b,!indexed,indexed);};
        for(bool reverse:{false,true}) {
            if(reverse)std::reverse(valid.references.begin(),valid.references.end());
            const auto old=probe(valid,false),actual=probe(valid,true);
            require(actual.framed_bytes==old.framed_bytes && actual.digest==old.digest && actual.digest==sha256(old.framed_bytes),
                "candidate dependency framing differs from full ID-order scan");++frames;
        }
        const auto error=[&](const Project& p,bool indexed){try{probe(p,indexed);return std::string{};}
            catch(const ValidationError& e){return std::string(e.what());}};
        for(const auto kind:{"crossing","missing-observed","invalid-source","observed-mismatch","identity","interior","padding","selector","terminal-crossing","unrelated-wide"}) {
            auto bad=valid;ProjectReference ref{"new-reference","far",Rva{0x22000},RelocationKind::Dir32,"missing",0,{},ReferenceState::Rejected};
            if(std::string_view(kind)=="crossing")ref.source=Rva{0xfff};
            if(std::string_view(kind)=="missing-observed")ref.observed_target=Rva{0x1000};
            if(std::string_view(kind)=="invalid-source"){ref.source=Rva{0x1001};ref.target_id="function";ref.addend=INT32_MIN;}
            if(std::string_view(kind)=="observed-mismatch"){ref.target_id="function";ref.observed_target=Rva{0x1001};}
            if(std::string_view(kind)=="identity")ref.target_id="table";
            if(std::string_view(kind)=="interior"){ref.target_id="function";ref.addend=1;}
            if(std::string_view(kind)=="padding")ref.source=Rva{0x1000+static_cast<std::uint32_t>(*valid.symbols[0].size)};
            if(std::string_view(kind)=="selector")ref.source=Rva{static_cast<std::uint32_t>(std::stoul(f.detail["tables"][0]["selectors"][0]["rva"].get<std::string>()))+1};
            if(std::string_view(kind)=="terminal-crossing")ref.source=Rva{static_cast<std::uint32_t>(storage.storage_end)-2};
            if(std::string_view(kind)=="unrelated-wide"){ref.target_id="far";ref.addend=INT64_MIN;}
            bad.references.push_back(ref);
            // A four-byte field in the two-byte padding is rejected by the
            // earlier unchanged physical-table sweep, before the tail oracle.
            const auto expected=std::string_view(kind)=="padding"?std::string("extra or crossing pointer field"):reference_tail_error_oracle(bad,storage);
            const auto old=error(bad,false),actual=error(bad,true);
            require(actual==old && (expected.empty()?actual.empty():actual.find(expected)!=actual.npos),
                "candidate first tail error differs: "+std::string(kind)+"; expected="+expected+"; old="+old+"; indexed="+actual);++errors;
        }
        auto bad=valid;
        bad.references.push_back({"z-first","far",Rva{0x22000},RelocationKind::Dir32,"table",0,{},ReferenceState::Unresolved});
        bad.references.push_back({"a-second","far",Rva{0x22004},RelocationKind::Rel32,"missing",0,Rva{0x1000},ReferenceState::Rejected});
        for(bool reverse:{false,true}) {
            if(reverse)std::reverse(bad.references.begin(),bad.references.end());
            const auto expected=reference_tail_error_oracle(bad,storage),actual=error(bad,true);
            require(!expected.empty() && actual==error(bad,false) && actual.find(expected)!=actual.npos,"candidate error order became lexical/source instead of native");++errors;
        }
    }
    std::cout<<"reference candidates byte-framing pairs="<<frames<<" independent ordered rejection/irrelevance pairs="<<errors<<" passed\n";
}
void reference_candidate_resource_tests() {
    auto f=fixture();const std::set<StableId> identities={"table"};
    const auto query=[&](detail::SwitchProofBudget& b){return detail::switch_reference_selection_probe(f.project,0x1000,0x1040,identities,"function",true,b);};
    for(unsigned boundary=0;boundary<3;++boundary) {
        detail::SwitchProofBudget b;
        if(boundary==0)b.owner_steps=262144-100;
        if(boundary==1)b.steps=16777216-100;
        bool reached=false;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& p){
            if(boundary==2 && p.phase=="native.index.complete"){b.staging=128u*1024*1024-1;reached=true;}});
        const auto old_steps=b.steps,old_owner=b.owner_steps;const auto result=query(b);
        require(!result.indexed && result.construction_steps==0 && result.query_steps==0 && b.steps==old_steps && b.owner_steps==old_owner,
            "candidate pre-work Scan admission changed counters or attempted construction");
        require(boundary!=2 || reached,"candidate staging admission control missed native boundary");
    }
    for(const auto phase:{"reference.candidates.allocate.begin","reference.candidates.build.begin","reference.candidates.query.begin","reference.candidates.sort.begin"}) {
        detail::SwitchProofBudget b;std::stop_source stop;NativeTaskControl control{stop.get_token()};b.control=&control;bool reached=false;
        detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& p){if(p.phase==phase){reached=true;stop.request_stop();}});
        try{query(b);throw std::runtime_error("candidate cancellation lost");}catch(const TaskCancelled&){}
        require(reached && !b.reuse,"candidate cancellation retained partial proof/index state");
    }
    for(const auto progress:{"reference candidate bucket initialization","reference candidate construction","reference candidate numeric query"}) {
        detail::SwitchProofBudget b;std::stop_source stop;NativeTaskControl control{stop.get_token()};b.control=&control;bool reached=false;
        control.progress=[&](const NativeTaskProgress& p){if(p.phase==progress){reached=true;stop.request_stop();}};
        try{query(b);throw std::runtime_error("candidate traversal cancellation lost");}catch(const TaskCancelled&){}
        require(reached,"candidate traversal lacked cancellation checkpoint");
    }
    for(unsigned boundary=0;boundary<3;++boundary) {
        detail::SwitchProofBudget b;bool reached=false,completed=false;detail::ScopedSwitchProofTrace trace([&](const detail::SwitchProofPhase& p){
            if(p.phase=="reference.candidates.build.complete")completed=true;
            if(p.phase=="reference.candidates.allocate.begin") {
                reached=true;
                if(boundary==0)b.staging=128u*1024*1024-1;
                if(boundary==1)b.owner_steps=262144-1;
                if(boundary==2)b.steps=16777216-1;
            }});
        try{query(b);throw std::runtime_error("candidate post-admission refusal silently fell back");}catch(const detail::SwitchProofLimit&){}
        require(reached && !completed && !b.reuse,"candidate partial refusal became a ready index or retried Scan");
    }
    auto scale=f.project;
    scale.symbols.push_back({"scale-target","scale",{},"allocation",Rva{0x90000},SymbolBinding::Local,SymbolKind::Data,4});
    while(scale.symbols.size()<4338)scale.symbols.push_back({"scale-symbol-"+std::to_string(scale.symbols.size()),"scale",{},
        "allocation",Rva{0x90000},SymbolBinding::Local,SymbolKind::Data,4});
    while(scale.references.size()<37705)scale.references.push_back({"scale-ref-"+std::to_string(scale.references.size()),"foreign",
        Rva{0xa0000},RelocationKind::Dir32,"scale-target",0,Rva{0x90000},ReferenceState::Rejected});
    detail::SwitchProofBudget scale_budget;
    const auto scale_result=detail::switch_reference_selection_probe(scale,0x1000,0x1040,identities,"function",true,scale_budget);
    require(scale_result.indexed && scale_result.construction_steps==220694
        && scale_result.ordinals==reference_scan_oracle(scale,0x1000,0x1040,identities,"function",true),
        "current-scale synthetic construction/order gate failed");
    require(scale_result.query_steps<1000 && scale_budget.owner_steps==220694+scale_result.query_steps,
        "current-scale synthetic query reintroduced a full traversal or reset its startup budget");
    std::cout<<"generated current-scale candidate gate: refs=37705 symbols=4338 construction_steps="<<scale_result.construction_steps
        <<" query_steps="<<scale_result.query_steps<<" candidate_staging="<<scale_result.staging_bytes<<" owner_steps="<<scale_budget.owner_steps<<'\n';
    std::cout<<"reference candidate pre-work Scan/cancellation/partial refusal/no-fallback controls passed\n";
}
void positives(){
    for(auto variant:{"","register","byte","external-call","outside-image-call","near32-jmp","near32-jcc","loop32","fs-read"}){auto f=fixture(true,variant);auto s=install(f);require(s.size()==1 && s[0].version==2,"v2 replay failed");
        require(s[0].tables[0].entry_ids.size()==7 && s[0].tables[0].size==28 && f.project.symbols[1].size==42,"compound size lost");
        require(f.project.references.back().target_id=="case","case label identity rebound");require(s[0].internal_symbol_ids==std::vector<StableId>{"table"},"case label was suppressed");}
    for(auto variant:{"","register","mask","mask-nonzero"}){auto f=fixture(false,variant,8);require(install(f)[0].tables[0].entry_ids.size()==8,"physical masked slots lost");}
    {auto mask3=fixture(false,"mask-nonzero",4);require(install(mask3)[0].tables[0].entry_ids.size()==4,"AND3 physical slot zero lost");}
    auto f=fixture(true,"",117,229);auto s=install(f);require(s[0].tables[0].entry_ids.size()==117,"117-slot enumeration lost IDs");
    require(f.project.extra_tables[1].rows[0][5].size()<2500,"UUIDs were copied into bounded proof");
    {auto alias=fixture(false,"",8);auto at=alias.project.symbols[1].rva->value;
        alias.project.symbols.push_back({"interior","interior_anchor",{},"allocation",Rva{at+4},SymbolBinding::Local,SymbolKind::Data,4});
        alias.project.references[0].target_id="interior";alias.project.references[0].addend=-4;alias.detail["aliases"]=Json::array({"interior"});
        auto storage=install(alias);require(storage[0].internal_symbol_ids==std::vector<StableId>({"interior","table"}),"reviewed interior alias lost");}
    {auto anchored=fixture(false,"",8);anchored.project.symbols[1].rva->value+=28;anchored.project.symbols[1].size=4;
        anchored.project.references[0].addend=-28;require(install(anchored)[0].tables[0].size==32,"physical range conflated with interior native anchor");}
    {auto island=fixture(false,"",8);auto bytes=original(island);auto& p=island.project;const auto oldcase=p.symbols[2].rva->value;
        const auto oldend=0x1000u+static_cast<unsigned>(*p.symbols[0].size);const auto tail=oldend-oldcase;
        const auto pointer=oldcase,newcase=pointer+32+2,end=newcase+tail;
        std::vector<std::byte> casebytes(bytes.begin()+(0x200+oldcase-0x1000),bytes.begin()+(0x200+oldend-0x1000));
        std::copy(casebytes.begin(),casebytes.end(),bytes.begin()+(0x200+newcase-0x1000));
        for(unsigned i=0;i<8;++i)testing::put32(bytes,0x200+pointer-0x1000+i*4,0x400000+newcase);
        bytes[0x200+pointer-0x1000+32]=std::byte{0x90};bytes[0x200+pointer-0x1000+33]=std::byte{0x90};
        testing::put32(bytes,0x200+p.references[0].source.value-0x1000,0x400000+pointer);
        // Locate the short unsigned branch from the generated fixture, preserving its new default head.
        for(unsigned i=0;i<oldcase-0x1000;++i)if(bytes[0x200+i]==std::byte{0x77}){bytes[0x201+i]=std::byte{static_cast<unsigned char>(newcase+6-0x1000-i-2)};break;}
        p.contributions[0].size=end-0x1000;p.symbols[1].rva=Rva{pointer};p.symbols[2].rva=Rva{newcase};p.references[0].observed_target=Rva{pointer};
        for(unsigned i=1;i<p.references.size();++i){p.references[i].source=Rva{pointer+4*(i-1)};p.references[i].observed_target=Rva{newcase};}
        island.detail["storage_end"]=std::to_string(end);island.detail["tables"][0]["rva"]=std::to_string(pointer);
        island.detail["code"]=Json::array({{{"rva","0x1000"},{"size",std::to_string(oldcase-0x1000)}},{{"rva",std::to_string(newcase)},{"size",std::to_string(tail)}}});
        replace_image(island,std::move(bytes));auto storage=install(island);
        require(storage[0].ranges.back().kind==FunctionStorageRangeKind::Executable && storage[0].executable_size==*p.symbols[0].size,"code after table island lost");}
    {auto stable=fixture();install(stable);
        for(auto& ref:stable.project.references){ref.file="references/repartitioned.csv";ref.line=25;}
        stable.project.modules[0].file="modules/repartitioned.toml";
        stable.project.extra_tables[0].path="sources/idrange-new.csv";
        std::reverse(stable.project.references.begin(),stable.project.references.end());
        require(detail::function_switch_storage_v2(stable.project,&stable.image,"",nullptr).size()==1,"transport locations changed semantic digest");}
    {auto siblings=fixture(false,"",4);auto bytes=original(siblings);const unsigned char code[]={
        0x8b,0x44,0x24,0x04,0x83,0xf8,0x03,0x77,0x1f,0xff,0x24,0x85,0x2c,0x10,0x40,0,
        0x8b,0x4c,0x24,0x08,0x83,0xf9,0x01,0x89,0xd2,0x77,0x0d,0xff,0x24,0x8d,0x3c,0x10,0x40,0,
        0xb8,0x2a,0,0,0,0xc3,0x31,0xc0,0xc3,0x90};
        for(std::size_t i=0;i<sizeof(code);++i)bytes[0x200+i]=std::byte{code[i]};
        for(unsigned i=0;i<4;++i)testing::put32(bytes,0x22c+i*4,0x401010);
        for(unsigned i=0;i<2;++i)testing::put32(bytes,0x23c+i*4,0x401022);
        auto& p=siblings.project;p.contributions[0].size=0x44;p.symbols[0].size=43;p.symbols[1].rva=Rva{0x102c};p.symbols[1].size=16;p.symbols[2].rva=Rva{0x1010};
        p.symbols.push_back({"table2","native2",{},"allocation",Rva{0x103c},SymbolBinding::Local,SymbolKind::Data,8});
        p.references[0].source=Rva{0x100c};p.references[0].observed_target=Rva{0x102c};
        for(unsigned i=1;i<p.references.size();++i){p.references[i].source=Rva{0x102c+4*(i-1)};p.references[i].observed_target=Rva{0x1010};}
        p.references.push_back({"dispatch2","allocation",Rva{0x101e},RelocationKind::Dir32,"table2",0,Rva{0x103c}});
        for(unsigned i=0;i<2;++i)p.references.push_back({"second"+std::to_string(i),"allocation",Rva{0x103c+4*i},RelocationKind::Dir32,"function",34,Rva{0x1022}});
        auto& d=siblings.detail;d["owner_size"]="43";d["executable_size"]="43";d["storage_end"]="0x1044";d["code"][0]["size"]="43";d["tables"][0]["rva"]="0x102c";
        d["tables"].push_back({{"symbol","table2"},{"rva","0x103c"},{"size","8"},{"dispatches",Json::array({"dispatch2"})},{"selectors",Json::array()}});
        replace_image(siblings,std::move(bytes));auto storage=install(siblings);require(storage[0].tables.size()==2,"whole sibling proof failed");
        d["tables"].erase(d["tables"].begin()+1);rejects([&]{preview(siblings);});}
}
void negatives(){
    for(auto variant:{"xbegin","sysenter"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"control effects");
    }
    for(auto variant:{"segment-ds","pop-ds","lds","les","lfs","lgs","lss"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"segment selector write");
    }
    for(auto variant:{"near16-jmp","near16-jcc","near16-call"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"16-bit relative control");
    }
    for(auto variant:{"outside-image-jmp","outside-image-jcc"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"relative branch target outside original image");
    }
    {auto f=fixture(true,"entry-call");rejects([&]{preview(f);},"alternate owner entry");}
    for(auto variant:{"indirect-register-call","indirect-memory-call"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"indirect or non-relative call");
    }
    for(auto variant:{"into-bypass","int-bypass"}) {
        auto f=fixture(true,variant);rejects([&]{preview(f);},"interrupt control");
    }
    {auto f=fixture(true,"external-call-clobber");rejects([&]{preview(f);},"unsigned bounds");}
    for(auto variant:{"flags","index-write","call","reversed","bypass","rep","high-bits","signed","sibling","fallthrough"}){
        auto f=fixture(true,variant);rejects([&]{preview(f);});}
    {auto f=fixture();f.project.references.back().state=ReferenceState::Rejected;rejects([&]{preview(f);},"accepted");}
    {auto f=fixture();f.project.references.pop_back();rejects([&]{preview(f);},"missing");}
    {auto f=fixture();auto r=f.project.references.back();r.id="duplicate";f.project.references.push_back(r);rejects([&]{preview(f);},"duplicate");}
    {auto f=fixture();auto r=f.project.references.back();r.id="crossing";--r.source.value;f.project.references.push_back(r);rejects([&]{preview(f);},"crossing");}
    {auto f=fixture();f.project.references.back().observed_target=Rva{0x1000};rejects([&]{preview(f);},"arithmetic");}
    {auto f=fixture();f.detail["tables"][0]["selectors"][0]["size"]="13";rejects([&]{preview(f);});}
    {auto f=fixture();auto bytes=original(f);auto at=static_cast<unsigned>(std::stoul(f.detail["tables"][0]["selectors"][0]["rva"].get<std::string>()));
        bytes[0x200+at-0x1000]=std::byte{7};replace_image(f,std::move(bytes));rejects([&]{preview(f);},"selector byte");}
    {auto f=fixture();auto bytes=original(f);testing::put32(bytes,0x200+f.project.references.back().source.value-0x1000,0x401000);
        replace_image(f,std::move(bytes));rejects([&]{preview(f);},"arithmetic");}
    {auto f=fixture();f.project.symbols.push_back({"foreign","foreign",{},"allocation",Rva{0x1002},SymbolBinding::Local,SymbolKind::Data,4});rejects([&]{preview(f);},"overlaps");}
    {auto f=fixture();auto ready=preview(f);f.project.extra_tables[1].rows={{"proof","function-owned-switch-storage-v2","function","source","1",ready}};
        f.project.references.back().provenance="changed";rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);},"stale");}
    {auto f=fixture();install(f);f.project.schema_version=2;rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"other",nullptr);},"schema");}
    {auto f=fixture();install(f);f.project.required_features["function-owned-switch-storage"]=3;rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"other",nullptr);},"version");}
    {auto f=fixture();f.project.extra_tables[1].rows={{"proof","function-owned-switch-storage-v8","function","source","1","{}"}};rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"other",nullptr);},"unknown");}
    {auto f=fixture();std::stop_source stop;stop.request_stop();NativeTaskControl control{stop.get_token()};
        try{preview(f,&control);throw std::runtime_error("cancellation lost");}catch(const TaskCancelled&){}require(f.project.extra_tables[1].rows.empty(),"cancelled preview mutated project");}
    {detail::SwitchProofBudget b;b.memory(100);
        {detail::ScopedSwitchProofStaging outer(b);b.memory(50);b.memory(7,true);b.step(3);
            {detail::ScopedSwitchProofStaging inner(b);b.memory(10);}
            require(b.staging==150 && b.staging_peak==160,"nested staging lifetime lost its parent reservation");}
        require(b.staging==100 && b.staging_peak==160 && b.retained==7 && b.steps==3 && b.owner_steps==3,
            "temporary staging release reset work, retained results or the peak");
        rejects([&]{detail::ScopedSwitchProofStaging scope(b);b.memory(128u*1024*1024);},"memory");
        require(b.staging==100 && b.retained==7 && b.steps==3,"refused temporary staging leaked or reset budgets");
        b.memory(128u*1024*1024-100);
        rejects([&]{b.memory(1);},"memory");
        require(b.staging_peak==128u*1024*1024,"staging ceiling changed");}
    {detail::SwitchProofBudget b;b.owner_steps=262144;rejects([&]{b.step();},"exhausted: owner");}
    {detail::SwitchProofBudget b;b.steps=16777216;rejects([&]{b.step();},"exhausted: aggregate");}
    {detail::SwitchProofBudget b;rejects([&]{b.memory(128u*1024*1024+1);},"memory");}
    {auto f=fixture();f.project.extra_tables[1].rows.push_back({"proof","function-owned-switch-storage-v2","function","source","1","{}"});
        rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);},"envelope");}
    {auto f=fixture();auto ready=preview(f);f.project.extra_tables[1].rows={{std::string(4096,'x'),"function-owned-switch-storage-v2","function","source","1",ready}};
        rejects([&]{detail::function_switch_storage_v2(f.project,nullptr,"",nullptr);},"CSV");}
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"storage_compiler_controls", [] { testing::storage_compiler_controls(fixture(),[](auto& f){return preview(f);},false); }},
        {"large_model_tests", large_model_tests},
        {"large_model_comparison_read_matches_the_preview", large_model_comparison_read_matches_the_preview},
        {"reference_candidate_selection_tests", reference_candidate_selection_tests},
        {"reference_candidate_proof_tests", reference_candidate_proof_tests},
        {"reference_candidate_resource_tests", reference_candidate_resource_tests},
        {"supporting_selection_policy_tests", supporting_selection_policy_tests},
        {"compact_native_index_tests", compact_native_index_tests},
        {"dependency_resource_tests", dependency_resource_tests},
        {"positives", positives},
        {"negatives", negatives},
        {"cone_tests", cone_tests},
        {"unsigned_tests", unsigned_tests},
        {"reproof_tests", reproof_tests},
        {"rename_refresh_tests", rename_refresh_tests},
        {"names_list_rename_refresh_tests", names_list_rename_refresh_tests},
        {"size_refresh_is_one_undo_step", size_refresh_is_one_undo_step},
        {"names_list_size_refresh_tests", names_list_size_refresh_tests},
        {"record_sizes_say_how_to_renew_a_proof", record_sizes_say_how_to_renew_a_proof},
        {"reuse_tests", reuse_tests},
        {"reuse_ownership_tests", reuse_ownership_tests},
    });
}
