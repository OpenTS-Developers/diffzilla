#include "diffzilla/fold.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/export.hpp"
#include <fstream>
#include "diffzilla/changes.hpp"
#include "synthetic_pe.hpp"
#include "test_case.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
using namespace diffzilla;
namespace {
void require(bool b,std::string_view message) { diffzilla::test::need(b,message); }
template<class F> void rejects(F f,std::string_view part) {
    try { f(); } catch(const ValidationError& e) { require(std::string_view(e.what()).find(part)!=std::string_view::npos,e.what());return; }
    throw std::runtime_error("Expected refusal: "+std::string(part));
}
std::uint32_t u32(const std::vector<std::byte>& b,std::size_t at) {
    std::uint32_t v=0;for(unsigned i=0;i<4;++i) v|=std::to_integer<std::uint32_t>(b.at(at+i))<<(8*i);return v;
}
std::uint16_t u16(const std::vector<std::byte>& b,std::size_t at) {
    return std::to_integer<std::uint16_t>(b.at(at)) | (std::to_integer<std::uint16_t>(b.at(at+1))<<8);
}
void permutation_preserves_object(const ExportPlan& plan,const CoffArtifact& original) {
    auto sections=std::vector<Section>{plan.sections().begin(),plan.sections().end()};
    auto symbols=std::vector<Symbol>{plan.symbols().begin(),plan.symbols().end()};
    auto relocations=std::vector<Relocation>{plan.relocations().begin(),plan.relocations().end()};
    auto sources=std::vector<FoldSource>{plan.fold_sources().begin(),plan.fold_sources().end()};
    std::ranges::reverse(sections);std::ranges::reverse(symbols);std::ranges::reverse(relocations);
    std::ranges::reverse(sources);for(auto& source:sources) std::ranges::reverse(source.emissions);
    auto permuted=emit_coff({std::move(sections),std::move(symbols),std::move(relocations),std::move(sources)});
    require(permuted.bytes==original.bytes && permuted.sections==original.sections && permuted.symbols==original.symbols,
            "Source-plan permutation changed unfolded COFF serialization or indices");
}
Project fixture(const PeImage& image) {
    Project p;p.id="project";p.name="Synthetic folded declarations";
    p.image={"image","synthetic.exe",image.sha256(),image.image_base(),image.image_size()};
    p.sections={{"text",".text",Rva{0x1000},0x1200}};
    p.modules={{"module-a","A","a.obj",{}},{"module-b","B","b.obj",{}}};
    p.contributions={{"allocation","module-a","text",Rva{0x1000},3,SectionKind::Code,1}};
    p.symbols={{"body","_physical_body",{},"allocation",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,3}};
    p.extra_tables={
      {"sources.csv",{"id","label","sha256","records"},{{"source","Generated declarations and original caller evidence",sha256("synthetic roles"),"2"}}},
      {"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},
        {{"proof-a","fold-correspondence","body","source","1","Synthetic distinct typed declaration A and caller identity"},
         {"proof-b","fold-correspondence","body","source","2","Synthetic distinct typed declaration B and caller identity"}}}
    };return p;
}
std::vector<Operation> additions() {
    FoldGroupPatch g;g.body_symbol_id="body";g.contribution_id="allocation";g.start=Rva{0x1000};g.size=3;g.evidence_id="proof-a";g.provenance="source:1";
    FoldMemberPatch a;a.group_id="group";a.declaration_key="decl:A";a.name="_A";a.binding=SymbolBinding::External;a.size=3;a.name_evidence=NameEvidence::Documented;a.declaration=DeclarationStatus::Reviewed;a.evidence_id="proof-a";a.provenance="source:1";
    auto b=a;b.declaration_key="decl:B";b.name="_B";b.evidence_id="proof-b";b.provenance="source:2";
    ComparisonUnitPatch ua;ua.module_id="module-a";ua.name="A TU";ua.object_path="a.obj";ua.translation_unit="src/a.cpp";ua.provenance="source:1";
    auto ub=ua;ub.module_id="module-b";ub.name="B TU";ub.object_path="b.obj";ub.translation_unit="src/b.cpp";
    FoldEmissionPatch ea;ea.member_id="member-a";ea.unit_id="unit-a";ea.provenance="source:1";
    auto eb=ea;eb.member_id="member-b";eb.unit_id="unit-b";
    auto repeated=ea;repeated.unit_id="unit-b";
    return {FoldGroupOperation{"group",EditMode::Add,g},FoldMemberOperation{"member-a",EditMode::Add,a},
        FoldMemberOperation{"member-b",EditMode::Add,b},ComparisonUnitOperation{"unit-a",EditMode::Add,ua},
        ComparisonUnitOperation{"unit-b",EditMode::Add,ub},FoldEmissionOperation{"emission-a",EditMode::Add,ea},
        FoldEmissionOperation{"emission-b",EditMode::Add,eb},FoldEmissionOperation{"inline-second-tu",EditMode::Add,repeated}};
}

void routing_records(const std::filesystem::path& root) {
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    for(auto at:{0x200u,0x240u}) {
        bytes[at]=std::byte{0xe8};testing::put32(bytes,at+1,0x1020-(0x1000+(at-0x200)+5));
        bytes[at+5]=std::byte{0xc3};
    }
    bytes[0x220]=std::byte{0xe8};testing::put32(bytes,0x221,static_cast<std::uint32_t>(-5));
    bytes[0x225]=std::byte{0xc3};
    testing::put32(bytes,0x400,0x401020);testing::put32(bytes,0x404,0x401021);
    auto image=parse_pe(std::move(bytes));auto p=fixture(image);
    p.symbols[0].size=6;p.contributions[0].size=6;
    p.sections.push_back({"rdata",".rdata",Rva{0x2000},0x2400});
    p.contributions.push_back({"target-allocation","module-a","text",Rva{0x1020},6,SectionKind::Code,1});
    p.contributions.push_back({"incoming-allocation","module-a","text",Rva{0x1040},6,SectionKind::Code,1});
    p.contributions.push_back({"vtable","module-a","rdata",Rva{0x2000},8,SectionKind::ReadOnlyData,4});
    p.symbols.push_back({"target","_physical_target",{},"target-allocation",Rva{0x1020},SymbolBinding::External,SymbolKind::Function,6});
    p.symbols.push_back({"incoming","_incoming",{},"incoming-allocation",Rva{0x1040},SymbolBinding::External,SymbolKind::Function,6});
    p.symbols.push_back({"vtable-symbol","_vtable",{},"vtable",Rva{0x2000},SymbolBinding::External,SymbolKind::Data,8});
    p.references={
        {"call","allocation",Rva{0x1001},RelocationKind::Rel32,"target",0,Rva{0x1020}},
        {"recursion","target-allocation",Rva{0x1021},RelocationKind::Rel32,"target",0,Rva{0x1020}},
        {"incoming-call","incoming-allocation",Rva{0x1041},RelocationKind::Rel32,"target",0,Rva{0x1020}},
        {"slot-a","vtable",Rva{0x2000},RelocationKind::Dir32,"target",0,Rva{0x1020}},
        {"slot-b","vtable",Rva{0x2004},RelocationKind::Dir32,"target",1,Rva{0x1021}}};
    p.schema_version=2;
    p.comparison_units={{"unit-a","module-a","A TU","a.obj","src/a.cpp",{},"source:1"},
                        {"unit-b","module-b","B TU","b.obj","src/b.cpp",{},"source:2"}};
    p.fold_groups={{"callers","body","allocation",Rva{0x1000},6,"proof-a","source:1",{}},
                   {"targets","target","target-allocation",Rva{0x1020},6,"proof-b","source:2",{}}};
    p.fold_members={
        {"caller-a","callers","decl:CallerA","_CallerA",{},SymbolBinding::External,6,NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-a","source:1"},
        {"caller-b","callers","decl:CallerB","_CallerB",{},SymbolBinding::External,6,NameEvidence::Inferred,DeclarationStatus::Reviewed,"proof-b","source:2"},
        {"target-a","targets","decl:TargetA","_TargetA",{},SymbolBinding::External,6,NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-a","source:1"},
        {"target-b","targets","decl:TargetB","_TargetB",{},SymbolBinding::External,6,NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-b","source:2"}};
    p.fold_emissions={{"caller-a-copy","caller-a","unit-a",{},true,true,"source:1"},
                      {"caller-b-copy","caller-b","unit-b",{},true,true,"source:2"},
                      {"target-a-copy","target-a","unit-a",{},true,true,"source:1"},
                      {"target-b-copy","target-b","unit-b",{},true,true,"source:2"}};
    p.fold_choices={
        {"caller-a-route","call","unit-a",FoldSourceContext::Member,"caller-a","target-a","proof-a","source:1"},
        {"caller-b-route","call","unit-b",FoldSourceContext::Member,"caller-b","target-a","proof-b","source:2"},
        {"caller-b-override","call","unit-b",FoldSourceContext::Emission,"caller-b-copy","target-b","proof-b","source:2"},
        {"target-a-recursion","recursion","unit-a",FoldSourceContext::Emission,"target-a-copy","target-a","proof-a","source:1"},
        {"target-b-recursion","recursion","unit-b",FoldSourceContext::Emission,"target-b-copy","target-b","proof-b","source:2"},
        {"incoming-route","incoming-call","unit-a",FoldSourceContext::Canonical,{},"target-a","proof-a","source:1"},
        {"slot-a-route","slot-a","unit-a",FoldSourceContext::Canonical,{},"target-a","proof-a","source:1"},
        {"slot-b-route","slot-b","unit-a",FoldSourceContext::Canonical,{},"target-b","proof-b","source:2"}};
    validate_structure(p);
    const auto original_references=p.references;
    for(auto id:{"callers","targets"}) {
        auto review=preview_fold_verification(p,image,id);require(review.valid,"Routing fixture proof failed");
        verify_fold(p,image,id,review.dependency_digest);
    }
    auto a=prepare_unit_export(p,"unit-a",image),b=prepare_unit_export(p,"unit-b",image);
    auto route=[&](const PreparedModuleExport& plan,std::string_view id) -> const Relocation& {
        auto r=std::ranges::find(plan.plan.relocations(),id,&Relocation::id);
        require(r!=plan.plan.relocations().end(),"Expected reference instance absent");return *r;
    };
    require(route(a,"copy:caller-a-copy:call").target_symbol_id=="emission:target-a-copy"
         && route(b,"copy:caller-b-copy:call").target_symbol_id=="emission:target-b-copy",
         "Cloned callers did not independently select their reviewed target");
    require(route(b,"copy:target-b-copy:recursion").target_symbol_id=="emission:target-b-copy","Recursion escaped its logical declaration");
    require(route(a,"slot-b").target_symbol_id=="logical:target-b" && route(a,"slot-b").addend==1,"External vtable target/addend was not preserved");
    auto routed_object=emit_coff(a.plan);
    const std::vector<StableId> routed_symbols{"emission:caller-a-copy","emission:target-a-copy","logical:target-b","incoming","vtable-symbol"};
    require(routed_object.symbols.size()==routed_symbols.size(),"Routed object lost a logical or canonical symbol");
    for(std::size_t i=0;i<routed_symbols.size();++i)
        require(routed_object.symbols[i].id==routed_symbols[i],"Known-address logical undefined did not share global RVA/ID ordering");
    const auto& logical=routed_object.symbols[2];const auto& vtable=routed_object.sections.back();
    const auto logical_raw=u32(routed_object.bytes,8)+logical.index*18;
    require(logical.section_index==0 && logical.offset==0 && u16(routed_object.bytes,logical_raw+12)==0,
            "Logical foreign target became a definition during symbol reordering");
    const auto slots=u32(routed_object.bytes,20+(vtable.index-1)*40+24);
    require(vtable.id=="vtable" && u32(routed_object.bytes,slots)==0
            && u32(routed_object.bytes,slots+4)==routed_object.symbols[1].index
            && u32(routed_object.bytes,slots+10)==4 && u32(routed_object.bytes,slots+14)==logical.index
            && u32(routed_object.bytes,vtable.raw_offset)==0 && u32(routed_object.bytes,vtable.raw_offset+4)==1,
            "Vtable serialization lost independently routed target indices or its nonzero addend");
    permutation_preserves_object(a.plan,routed_object);
    require(std::ranges::equal(p.references,original_references,[](const auto& x,const auto& y) {
        return x.id==y.id && x.contribution_id==y.contribution_id && x.source==y.source && x.kind==y.kind
            && x.target_id==y.target_id && x.addend==y.addend && x.observed_target==y.observed_target && x.state==y.state && x.provenance==y.provenance;
    }),"Contextual routing edited canonical intent");
    save_project_new(p,root/"routing");
    {std::ofstream f(root/"routing.exe",std::ios::binary);auto data=image.bytes();f.write(reinterpret_cast<const char*>(data.data()),data.size());}
    auto snapshot=load_project_snapshot(root/"routing");
    auto package=export_project(snapshot,image,root/"routing-export");require(package.exported==2 && !package.blocked,"Routing package is incomplete");
    auto missing=p;
    std::erase_if(missing.fold_choices,[](const auto& c){return c.id=="caller-b-route" || c.id=="caller-b-override";});
    invalidate_fold_verification(missing);
    for(auto id:{"callers","targets"}) verify_fold(missing,image,id,preview_fold_verification(missing,image,id).dependency_digest);
    rejects([&]{prepare_unit_export(missing,"unit-b",image);},"fold-role-missing");
    auto local=p;
    auto member=std::ranges::find(local.fold_members,"target-b",&FoldMember::id);
    member->binding=SymbolBinding::Local;member->scope="src/b.cpp";
    // The unit-a vtable cannot reach a local target; remove that foreign context.
    std::erase_if(local.fold_choices,[](const auto& c){return c.id=="slot-b-route";});
    invalidate_fold_verification(local);
    for(auto id:{"callers","targets"}) verify_fold(local,image,id,preview_fold_verification(local,image,id).dependency_digest);
    auto local_object=emit_coff(prepare_unit_export(local,"unit-b",image).plan);
    auto primary=std::ranges::find(local_object.symbols,"emission:target-b-copy",[](const auto& r){return r.id;});
    require(primary!=local_object.symbols.end(),"Local target was lost");
    auto raw=u32(local_object.bytes,8)+primary->index*18;
    require(local_object.bytes[raw+16]==std::byte{3} && local_object.bytes[raw+17]==std::byte{0},"Local target gained external binding/auxiliary");
}

void auxiliary_sizes() {
    Section section{"body",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{{std::byte{0x31},std::byte{0xc0},std::byte{0xc3}}}};
    Symbol a{"a","_A",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"body",0},3};
    auto b=a;b.id="b";b.name="_B";
    auto object=emit_coff({{section},{b,a},{}});
    require(u32(object.bytes,12)==6,"Function auxiliary slots were not counted");
    require(object.symbols[0].index==2 && object.symbols[1].index==4,"Primary indices must skip auxiliary slots");
    auto table=u32(object.bytes,8);
    require(u32(object.bytes,table+2*18+22)==3 && u32(object.bytes,table+4*18+22)==3,"Same-entry definitions lost their independent extents");
    require(u32(object.bytes,table+2*18+30)==4 && u32(object.bytes,table+4*18+30)==0,"Next-function auxiliary indices are invalid");
    a.size=4;rejects([&]{write_coff({{section},{a},{}});},"Invalid confirmed function size");
    a.size=0;rejects([&]{write_coff({{section},{a},{}});},"Invalid confirmed function size");
}
void residual_slices(const std::filesystem::path& root) {
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    // Three independently decodable functions; only the interior call/ret body is folded.
    for(auto at:{0x200u,0x206u,0x20du}) {
        bytes[at]=std::byte{0xe8};
        const auto target=at==0x200u?0x100du:0x1000u;
        testing::put32(bytes,at+1,target-(0x1000+(at-0x200)+5));
        bytes[at+5]=std::byte{0xc3};
    }
    bytes[0x20c]=std::byte{0x90};
    auto image=parse_pe(std::move(bytes));auto p=fixture(image);
    p.contributions[0].size=19;p.symbols[0].rva=Rva{0x1006};p.symbols[0].size=6;
    p.symbols.push_back({"z-prefix","_prefix",{},"allocation",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,6});
    p.symbols.push_back({"a-suffix","_suffix",{},"allocation",Rva{0x100d},SymbolBinding::External,SymbolKind::Function,6});
    p.references={{"prefix-call","allocation",Rva{0x1001},RelocationKind::Rel32,"a-suffix",0,Rva{0x100d}},
                  {"body-call","allocation",Rva{0x1007},RelocationKind::Rel32,"z-prefix",0,Rva{0x1000}},
                  {"suffix-call","allocation",Rva{0x100e},RelocationKind::Rel32,"z-prefix",0,Rva{0x1000}}};
    save_project_new(p,root/"slices-base");ProjectEditor editor(load_project_snapshot(root/"slices-base"));
    auto ops=additions();
    for(auto& op:ops) {
        auto value=op.data();
        if(auto* group=std::get_if<FoldGroupOperation>(&value)) {group->patch.start=Rva{0x1006};group->patch.size=6;}
        if(auto* member=std::get_if<FoldMemberOperation>(&value)) member->patch.size=6;
        if(auto* emission=std::get_if<FoldEmissionOperation>(&value);emission && emission->id=="emission-b") emission->patch.unit_id="unit-a";
        op=std::visit([](auto&& record)->Operation {return std::move(record);},value);
    }
    apply_operations(editor,ops,"Fold an interior function with surviving neighbors");
    auto folded=editor.draft();auto review=preview_fold_verification(folded,image,"group");
    require(review.valid,"Interior call/ret fold fixture failed verification");
    verify_fold(folded,image,"group",review.dependency_digest);
    auto prepared=prepare_unit_export(folded,"unit-a",image);auto object=emit_coff(prepared.plan);
    const std::vector<StableId> section_ids{"slice:allocation:4096:4102","emission:emission-a",
                                            "emission:emission-b","slice:allocation:4108:4115"};
    const std::vector<std::uint32_t> rvas{0x1000,0x1006,0x1006,0x100c},sizes{6,6,6,7},fields{1,1,1,2};
    require(object.sections.size()==4 && object.symbols.size()==4 && prepared.plan.relocations().size()==4,
            "Interior fold did not retain both canonical slices and both emissions");
    for(std::size_t i=0;i<section_ids.size();++i) {
        const auto& record=object.sections[i];
        require(record.id==section_ids[i] && record.index==i+1,
                "Residual slices/emissions are not ordered by original RVA with deterministic ID ties");
        auto section=std::ranges::find(prepared.plan.sections(),record.id,&Section::id);
        require(section!=prepared.plan.sections().end() && section->original_rva.value==rvas[i]
                && section_size(*section)==sizes[i],"Slicing changed an original byte span");
        auto original=image.read(Rva{rvas[i]},sizes[i]);
        require(std::get<InitializedData>(section->storage).bytes==original,"Fold plan changed original bytes");
        testing::put32(original,fields[i],0);
        require(std::ranges::equal(original,std::span<const std::byte>{object.bytes}.subspan(record.raw_offset,sizes[i])),
                "Serialized slice/copy changed non-relocated original bytes or retained a stale displacement");
        const auto header=20+i*40;
        require(u32(object.bytes,header+16)==sizes[i] && u32(object.bytes,header+20)==record.raw_offset
                && u16(object.bytes,header+32)==1,"Serialized section extent or relocation count is wrong");
        const auto relocation=u32(object.bytes,header+24);
        require(u32(object.bytes,relocation)==fields[i] && u32(object.bytes,relocation+4)==(i==0?14u:8u)
                && u16(object.bytes,relocation+8)==0x14,"Relocation lost its slice-relative offset or reordered target index");
    }
    const std::vector<StableId> symbol_ids{"z-prefix","emission:emission-a","emission:emission-b","a-suffix"};
    const auto table=u32(object.bytes,8);
    require(u16(object.bytes,2)==4 && u32(object.bytes,12)==16,"Interior fold COFF table counts are wrong");
    for(std::size_t i=0;i<symbol_ids.size();++i) {
        const auto& record=object.symbols[i];const auto offset=i==3?1u:0u;
        require(record.id==symbol_ids[i] && record.index==8+2*i && record.section_index==i+1 && record.offset==offset,
                "Unfolded symbol order or section-relative offset changed");
        const auto raw=table+record.index*18;
        require(u32(object.bytes,raw+8)==offset && u16(object.bytes,raw+12)==i+1
                && u16(object.bytes,raw+14)==0x20 && object.bytes[raw+17]==std::byte{1},
                "Serialized folded/canonical function definition is wrong");
        require(u32(object.bytes,raw+22)==6 && u32(object.bytes,raw+30)==(i==3?0u:record.index+2),
                "Original-address function order broke extent or next-function auxiliary indices");
    }
    permutation_preserves_object(prepared.plan,object);
    std::ranges::reverse(folded.symbols);std::ranges::reverse(folded.references);
    std::ranges::reverse(folded.fold_members);std::ranges::reverse(folded.fold_emissions);
    std::ranges::reverse(folded.comparison_units);
    require(fold_dependency_digest(folded,"group")==review.dependency_digest,"Source permutation invalidated interior fold proof");
    auto aliased=folded;for(auto& reference:aliased.references)reference.alias_id="library-alias";
    require(fold_dependency_digest(aliased,"group")==review.dependency_digest,"A relocation's library alias invalidated a fold proof");
    auto reordered=emit_coff(prepare_unit_export(folded,"unit-a",image).plan);
    require(reordered.bytes==object.bytes && reordered.sections==object.sections && reordered.symbols==object.symbols,
            "Project record permutation changed residual-slice export");
}

void native_records(const PeImage& image,const std::filesystem::path& root) {
    auto p=fixture(image);save_project_new(p,root/"base");
    auto snapshot=load_project_snapshot(root/"base");ProjectEditor editor(snapshot);
    auto ops=additions();auto result=apply_operations(editor,ops,"Create reviewed logical declarations");
    require(result.changed && editor.draft().schema_version==2,"First fold group did not atomically upgrade schema");
    require(editor.draft().contributions.size()==1,"Logical declarations changed physical ownership");
    require(editor.draft().fold_members.size()==2 && editor.draft().fold_emissions.size()==3,"Logical declarations and TU instances were conflated");
    auto review=preview_fold_verification(editor.draft(),image,"group");
    require(review.valid,"Simple contiguous body should verify");
    rejects([&]{std::vector<Operation> x{FoldVerifyOperation{"group",std::string(64,'0')}};apply_operations(editor,x,"Stale verification",{},&image);},"stale");
    require(editor.draft().fold_groups[0].verification_digest.empty(),"Rejected review modified the draft");
    std::vector<Operation> verify{FoldVerifyOperation{"group",review.dependency_digest}};
    require(apply_operations(editor,verify,"Verify reviewed correspondence",{},&image).changed,"Verification was not adopted");
    require(editor.draft().fold_members[0].declaration==DeclarationStatus::Verified,"Verification lost declaration status");
    auto unit_a = prepare_unit_export(editor.draft(), "unit-a", image);
    auto unit_b = prepare_unit_export(editor.draft(), "unit-b", image);
    require(unit_a.plan.sections().size() == 1 && unit_b.plan.sections().size() == 2,
            "Same-TU/cross-TU emissions did not replace/materialize physical storage");
    require(unit_a.plan.symbols().size() == 1 && unit_b.plan.symbols().size() == 2,
            "Canonical definition was redundantly emitted with logical copies");
    auto object_a = emit_coff(unit_a.plan), object_b = emit_coff(unit_b.plan);
    require(object_a.symbols.size() == 1 && object_b.symbols.size() == 2, "Emitted copies lack definitions");
    const std::vector<StableId> tied_ids{"emission:emission-b","emission:inline-second-tu"};
    require(object_b.sections.size()==2,"Same-address copies lost a section");
    const auto symbol_table=u32(object_b.bytes,8);
    for(std::size_t i=0;i<tied_ids.size();++i) {
        const auto& section=object_b.sections[i];const auto& symbol=object_b.symbols[i];
        require(section.id==tied_ids[i] && section.index==i+1 && symbol.id==tied_ids[i]
                && symbol.index==4+2*i && symbol.section_index==section.index && symbol.offset==0,
                "Same-RVA unfolded sections/symbols did not use stable ID ties");
        const auto header=20+i*40;const auto raw=symbol_table+symbol.index*18;
        require(u32(object_b.bytes,header+16)==3 && u32(object_b.bytes,header+20)==section.raw_offset
                && object_b.bytes[section.raw_offset]==std::byte{0x31}
                && object_b.bytes[section.raw_offset+1]==std::byte{0xc0}
                && object_b.bytes[section.raw_offset+2]==std::byte{0xc3},"Same-RVA serialization changed copied byte spans");
        require(u32(object_b.bytes,raw+8)==0 && u16(object_b.bytes,raw+12)==section.index
                && u32(object_b.bytes,raw+22)==3 && u32(object_b.bytes,raw+30)==(i==0?6u:0u),
                "Same-RVA function records lost offsets, extents or next-function indices");
    }
    permutation_preserves_object(unit_b.plan,object_b);
    require(unit_b.plan.fold_sources().size() == 1 && editor.draft().contributions.size() == 1,
            "Copies changed canonical allocation or duplicated their source proof");
    for (const auto& section : unit_b.plan.sections()) require(section.original_rva.value == 0x1000,
            "Copy received an invented original RVA");
    auto altered = std::vector<Section>{unit_b.plan.sections().begin(), unit_b.plan.sections().end()};
    std::get<InitializedData>(altered[0].storage).bytes[0] = std::byte{0x90};
    ExportPlan corrupt{std::move(altered), {unit_b.plan.symbols().begin(), unit_b.plan.symbols().end()}, {},
                       {unit_b.plan.fold_sources().begin(), unit_b.plan.fold_sources().end()}};
    rejects([&] { emit_coff(corrupt); }, "derived bytes");
    ExportPlan unexplained{{unit_b.plan.sections().begin(), unit_b.plan.sections().end()},
                          {unit_b.plan.symbols().begin(), unit_b.plan.symbols().end()}, {}};
    rejects([&] { emit_coff(unexplained); }, "no declared fold source");
    ExportOptions small; small.object_bytes = 64;
    rejects([&] { prepare_unit_export(editor.draft(), "unit-b", image, small); }, "export-limit");
    ExportOptions physical; physical.mode = ExportMode::Physical;
    auto original = prepare_unit_export(editor.draft(), "unit-a", image, physical);
    require(original.plan.sections().size() == 1 && original.plan.symbols()[0].name == "_physical_body",
            "Physical mode lost canonical ownership/name");
    auto extra_tu=editor.draft();
    extra_tu.comparison_units.push_back({"unit-extra","module-a","Extra TU","extra.obj","src/extra.cpp",{},"source:1"});
    extra_tu.fold_emissions.push_back({"extra-copy","member-a","unit-extra",{},true,true,"source:1"});
    invalidate_fold_verification(extra_tu);
    verify_fold(extra_tu,image,"group",preview_fold_verification(extra_tu,image,"group").dependency_digest);
    auto extra_plan=prepare_unit_export(extra_tu,"unit-extra",image);
    require(extra_plan.plan.sections().size()==1 && extra_plan.plan.symbols().size()==1,
            "Additional TU duplicated unrelated physical layout");
    save_project_new(extra_tu,root/"extra-tu");
    require(export_project(load_project_snapshot(root/"extra-tu"),image,root/"extra-tu-export").exported==3,
            "Separate TU objects were not published");
    auto foreign_only=editor.draft(); foreign_only.fold_emissions[0].enabled=false;
    invalidate_fold_verification(foreign_only);
    verify_fold(foreign_only,image,"group",preview_fold_verification(foreign_only,image,"group").dependency_digest);
    save_project_new(foreign_only,root/"foreign-only");
    const auto foreign_package=export_project(load_project_snapshot(root/"foreign-only"),image,root/"foreign-only-export");
    require(foreign_package.exported==1 && foreign_package.empty==1,"Canonical body survived as an extra definition");
    auto intersecting=editor.draft();
    intersecting.symbols.push_back({"inside","_inside",{},"allocation",Rva{0x1001},SymbolBinding::External,SymbolKind::Data,1});
    require(!preview_fold_verification(intersecting,image,"group").valid,"Intersecting symbol dependency was verified");
    auto verified=editor.draft().fold_groups[0].verification_digest;
    require(verified==fold_dependency_digest(editor.draft(),"group"),"Verification cannot validate itself after adoption");
    require(editor.undo() && editor.draft().fold_groups[0].verification_digest.empty(),"Undo did not reverse verification");
    require(editor.redo() && editor.draft().fold_groups[0].verification_digest==verified,"Redo did not restore verification");
    save_project_new(editor.draft(),root/"saved");
    auto reopened=load_project_snapshot(root/"saved");
    {
        ProjectEditor revocation(reopened);
        FoldMemberPatch patch; patch.declaration=DeclarationStatus::Reviewed;
        const std::vector<Operation> operations{FoldMemberOperation{"member-a",EditMode::Update,patch}};
        apply_operations(revocation,operations,"Revoke verified declaration status");
        require(revocation.draft().fold_groups[0].verification_digest.empty(),"Explicit verification revocation retained a sealed proof");
        require(revocation.undo() && revocation.draft().fold_groups[0].verification_digest==verified,"Revocation Undo lost the exact proof");
    }
    {
        ProjectEditor scoped(reopened), full(reopened);
        SymbolPatch patch; patch.name = "_renamed_physical_body";
        const std::vector<Operation> operations{SymbolOperation{"body", EditMode::Update, patch}};
        require(apply_operations(scoped, operations, "Rename proof dependency").changed,
                "Scoped symbol update did not change proof dependency");
        require(full.apply("Rename proof dependency", [](Project& project) {
            std::ranges::find(project.symbols, "body", &ProjectSymbol::id)->name = "_renamed_physical_body";
        }), "Independent proof callback did not change dependency");
        const auto resulting_files = [&](const Project& project) {
            auto files = reopened.project().files.materialize();
            const auto changes = prepare_project_changes(reopened, project, "Compare proof history");
            for (const auto& change : changes.files()) {
                if (change.after) files[change.path] = *change.after;
                else files.erase(change.path);
            }
            return files;
        };
        require(scoped.draft().fold_groups[0].verification_digest.empty(), "Scoped update retained stale fold proof");
        require(resulting_files(scoped.draft()) == resulting_files(full.draft()), "Scoped proof invalidation differs from full comparison");
        require(scoped.undo() && full.undo() && scoped.draft().fold_groups[0].verification_digest == verified,
                "Scoped undo lost exact prior fold proof");
        require(resulting_files(scoped.draft()) == resulting_files(full.draft()), "Scoped proof undo bytes differ");
        require(scoped.redo() && full.redo() && scoped.draft().fold_groups[0].verification_digest.empty(),
                "Scoped redo restored stale fold proof");
        require(resulting_files(scoped.draft()) == resulting_files(full.draft()), "Scoped proof redo bytes differ");
    }
    auto first = export_project(reopened,image,root/"export");
    auto second = export_project(reopened,image,root/"export-repeat");
    require(first.export_id==second.export_id && first.exported==2 && first.blocked==0,
            "Copied packages are incomplete or nondeterministic");
    auto physical_package = export_project(reopened,image,root/"physical",{},nullptr,physical);
    require(physical_package.exported==1 && physical_package.empty==1,"Physical package changed ownership");
    ExportOptions tiny; tiny.staging_bytes=1024;
    rejects([&]{export_project(reopened,image,root/"refused",{},nullptr,tiny);},"limit");
    require(!std::filesystem::exists(root/"refused"),"Budget refusal published a partial package");
    // The defaults bound arithmetic, not project size: a project whose model needs 600 MiB of staging still exports.
    require(ExportOptions{}.staging_bytes >= std::uint64_t{64} << 30 && ExportOptions{}.package_files >= 100000
            && ExportOptions{}.object_bytes >= std::uint64_t{1} << 32, "Export defaults would refuse a large project");
    ExportOptions above; above.staging_bytes=ExportOptions::staging_ceiling+1;
    rejects([&]{export_project(reopened,image,root/"above",{},nullptr,above);},"may only be lowered");

    require(reopened.project().schema_version==2 && reopened.project().fold_groups[0].verification_digest==verified,"Save/reopen lost typed fold records");
    auto changes = prepare_project_changes(snapshot, editor.draft(), "Persist reviewed fold records");
    auto committed = commit_project_changes(snapshot, changes);
    require(committed.snapshot.project().schema_version == 2, "Commit lost schema upgrade");
    auto reversed = commit_project_changes(committed.snapshot, reverse_project_changes(changes));
    require(reversed.snapshot.project().schema_version == 1 && reversed.snapshot.project().digest == snapshot.project().digest,
            "Durable reversal failed to restore the exact schema-1 base");
    rejects([&]{std::vector<Operation> x{FoldGroupOperation{"group",EditMode::Remove,{}}};apply_operations(editor,x,"Remove live group");},"missing dependency");
    require(editor.draft().fold_groups.size()==1,"Dependency refusal partially applied");
    FoldMemberPatch renamed;renamed.name="_RenamedA";
    std::vector<Operation> change{FoldMemberOperation{"member-a",EditMode::Update,renamed}};
    apply_operations(editor,change,"Change reviewed linkage");
    require(editor.draft().fold_groups[0].verification_digest.empty(),"Dependent edit left stale verification usable");
    require(editor.undo() && editor.draft().fold_groups[0].verification_digest==verified,"Undo failed to restore the previous proof");
    require(editor.undo() && editor.undo() && editor.draft().schema_version==1 && editor.draft().fold_groups.empty(),"One creation undo did not restore schema 1");
    auto candidate=reopened.project();candidate.fold_groups[0].size=2;candidate.symbols[0].size=2;
    require(!preview_fold_verification(candidate,image,"group").valid,"Truncated body/extent was verified");
    auto weak_only = reopened.project();
    auto evidence_table = std::ranges::find_if(weak_only.extra_tables, [](const auto& t) { return t.path.starts_with("evidence/"); });
    require(evidence_table != weak_only.extra_tables.end(), "Evidence table disappeared");
    auto weak_row = std::ranges::find_if(evidence_table->rows, [](const auto& row) { return row[0] == "proof-b"; });
    require(weak_row != evidence_table->rows.end(), "Declaration evidence disappeared");
    (*weak_row)[1] = "weak-alias";
    require(!preview_fold_verification(weak_only, image, "group").valid,
            "Weak alias evidence was promoted to a distinct verified declaration");
    auto reordered=reopened.project();std::ranges::reverse(reordered.fold_members);std::ranges::reverse(reordered.fold_emissions);
    require(fold_dependency_digest(reordered,"group")==verified,"Record order changed verification identity");
    require(fold_record_id(p,"member","declaration")==fold_record_id(p,"member","declaration"),"Derived IDs are unstable");
}
}
static PeImage fold_image() {
    testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
    bytes[0x200]=std::byte{0x31};bytes[0x201]=std::byte{0xc0};bytes[0x202]=std::byte{0xc3};
    return parse_pe(std::move(bytes));
}
// With a directory argument, writes the fixtures there for the fold workflows and keeps them.
int main(int argc,char** argv) {
    if(!diffzilla::test::runner_arguments(argc,argv)) {
        if(argc!=2) { std::cerr<<"Usage: diffzilla_fold_tests [DIRECTORY]\n"; return 2; }
        const auto path=std::filesystem::absolute(argv[1]);
        try {
            auto image=fold_image();std::filesystem::create_directory(path);
            { std::ofstream file(path/"original.exe",std::ios::binary); const auto data=image.bytes(); file.write(reinterpret_cast<const char*>(data.data()),data.size()); }
            auxiliary_sizes();native_records(image,path);routing_records(path);residual_slices(path);
            std::cout<<"Fold records, verification, persistence and COFF extents passed\n";return 0;
        } catch(const std::exception& e) { std::filesystem::remove_all(path);std::cerr<<e.what()<<'\n';return 1; }
    }
    using diffzilla::test::TempDir;
    // A body may end with the instructions that the project's compiler fills with, and with no others.
    const auto fill_after_the_code=[] {
        testing::SyntheticPe shape;shape.imports=false;auto bytes=shape.build();
        for(std::size_t n=0;const auto value:{0x40,0xc3,0x8b,0xc0})bytes[0x200+n++]=static_cast<std::byte>(value);
        const auto image=parse_pe(std::move(bytes));
        const auto accepted=[&](std::string compiler) {
            TempDir root("diffzilla-fold");
            auto p=fixture(image);p.toolchain=std::move(compiler);
            p.contributions[0].size=4;p.symbols[0].size=4;derive_format_state(p);save_project_new(p,root.path()/"project");
            ProjectEditor editor(load_project_snapshot(root.path()/"project"));
            auto ops=additions();
            for(auto& op:ops) {
                auto value=op.data();
                if(auto* group=std::get_if<FoldGroupOperation>(&value)) group->patch.size=4;
                if(auto* member=std::get_if<FoldMemberOperation>(&value)) member->patch.size=4;
                op=std::visit([](auto&& record)->Operation {return std::move(record);},value);
            }
            apply_operations(editor,ops,"Fold a body with fill");
            return preview_fold_verification(editor.draft(),image,"group").valid;
        };
        require(accepted("watcom10.6"),"The fill of the project's compiler is refused");
        require(!accepted("msvc6"),"Another compiler's fill is accepted");
    };
    return diffzilla::test::run(argc,argv,{
        {"auxiliary_sizes",auxiliary_sizes},
        {"native_records",[]{TempDir root("diffzilla-fold");native_records(fold_image(),root.path());}},
        {"routing_records",[]{TempDir root("diffzilla-fold");routing_records(root.path());}},
        {"fill_after_the_code",fill_after_the_code},
        {"residual_slices",[]{TempDir root("diffzilla-fold");residual_slices(root.path());}},
    });
}
