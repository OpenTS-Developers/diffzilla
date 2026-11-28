#include "switch_storage_key.hpp"
#include <algorithm>
#include <functional>
#include <iostream>
#include <limits>
#include <stop_token>
#include <type_traits>
#include "test_case.hpp"

using namespace diffzilla;
namespace {
using ::diffzilla::test::require;
std::string key(const Project& p) {detail::SwitchProofBudget budget;return detail::switch_proof_input_key(p,budget);}
Project fixture() {
    Project p;p.id="project";p.name="name";p.schema_version=3;p.image={"image","original","sha",0x400000,0x3000};
    p.sections={{"s1",".text",Rva{0x1000},0x1200},{"s2",".data",Rva{0x2000},0x2100}};
    p.modules={{"m1","module1","module1.obj","module1.toml"},{"m2","module2","module2.obj","module2.toml"}};
    p.contributions={{"c1","m1","s1",Rva{0x1000},64,SectionKind::Code,4,true,"source:1"},
        {"c2","m2","s2",Rva{0x2000},32,SectionKind::Data,8,false,"source:2"}};
    p.symbols={{"f1","_first","first","c1",Rva{0x1000},SymbolBinding::External,SymbolKind::Function,32,"t1","catalog1","source:1"},
        {"f2","second","second","c2",Rva{0x2000},SymbolBinding::Local,SymbolKind::Data,16,"t2","catalog2","source:2"}};
    p.references={{"r1","c1",Rva{0x1004},RelocationKind::Dir32,"f2",-3,Rva{0x1ffd},ReferenceState::Accepted,"source:1","first.csv",2},
        {"r2","c2",Rva{0x2004},RelocationKind::Rel32,"f1",7,Rva{0x1007},ReferenceState::Rejected,"source:2","second.csv",3}};
    p.types={{"t1","type1",16,4,"type1.toml"},{"t2","type2",32,8,"type2.toml"}};
    p.diagnostics={{Severity::Warning,"warning","f1","m1","first diagnostic"},{Severity::Error,"error","f2","m2","second diagnostic"}};
    p.fold_groups={{"g1","f1","c1",Rva{0x1000},32,"e1","source:1","verified1"},
        {"g2","f2","c2",Rva{0x2000},16,"e2","source:2","verified2"}};
    p.fold_members={{"fm1","g1","decl1","name1","scope1",SymbolBinding::External,32,NameEvidence::Documented,DeclarationStatus::Reviewed,"e1","source:1"},
        {"fm2","g2","decl2","name2","scope2",SymbolBinding::Local,16,NameEvidence::Unknown,DeclarationStatus::Provisional,"e2","source:2"}};
    p.comparison_units={{"u1","m1","unit1","one.obj","one.cpp","view1","source:1"},
        {"u2","m2","unit2","two.obj","two.cpp","view2","source:2"}};
    p.fold_emissions={{"em1","fm1","u1","view1",true,false,"source:1"},{"em2","fm2","u2","view2",false,true,"source:2"}};
    p.fold_choices={{"fc1","r1","u1",FoldSourceContext::Canonical,"fm1","fm2","e1","source:1"},
        {"fc2","r2","u2",FoldSourceContext::Emission,"em2","fm1","e2","source:2"}};
    p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"source","label","sha","1"},{"other","other label","sha2","2"}}},
        {"evidence/arbitrary.csv",{"id","kind","entity","source","record","detail"},
            {{"e1","unrecognized-kind","f1","source","1","{\"descriptor\":[1,2]}"},{"e2","unknown","f2","other","2",""}}}};
    p.required_features={{"feature1",1},{"feature2",2}};
    p.root="old-root";p.files={{"old.csv","original raw bytes"}};p.digest="stored-digest";return p;
}
std::size_t checks=0;
void changed(const Project& base,const std::function<void(Project&)>& mutate,std::string_view label) {
    auto p=base;mutate(p);require(key(p)!=key(base),"retained field omitted: "+std::string(label));++checks;
}
template<class Accessor>void optional_cases(const Project& base,Accessor access,std::string_view label) {
    auto absent=base,zero=base,one=base;
    using T=typename std::remove_reference_t<decltype(access(zero))>::value_type;
    access(absent).reset();access(zero)=T{};access(one)=T{1};
    require(key(absent)!=key(base) && key(zero)!=key(base) && key(one)!=key(base),"optional field omitted: "+std::string(label));
    require(key(absent)!=key(zero) && key(zero)!=key(one),"optional presence/value collision: "+std::string(label));++checks;
}
void coverage() {
    const auto p=fixture();require(key(p)==key(p),"identical model key changed");
#define TEXT(field) changed(p,[](Project& q){q.field+='!';},#field)
#define NUM(field) changed(p,[](Project& q){++q.field;},#field)
#define SET(field,value) changed(p,[](Project& q){q.field=value;},#field)
#define OPT(field) optional_cases(p,[](Project& q)->auto&{return q.field;},#field)
    TEXT(id);TEXT(name);NUM(schema_version);
    TEXT(image.id);TEXT(image.name);TEXT(image.sha256);NUM(image.image_base);NUM(image.image_size);
    TEXT(sections[0].id);TEXT(sections[0].name);NUM(sections[0].start.value);NUM(sections[0].end);
    TEXT(modules[0].id);TEXT(modules[0].name);TEXT(modules[0].object_path);TEXT(modules[0].file);
    TEXT(contributions[0].id);TEXT(contributions[0].module_id);TEXT(contributions[0].section_id);NUM(contributions[0].rva.value);
    NUM(contributions[0].size);SET(contributions[0].kind,SectionKind::Bss);OPT(contributions[0].alignment);
    SET(contributions[0].comdat,false);TEXT(contributions[0].provenance);
    TEXT(symbols[0].id);TEXT(symbols[0].name);TEXT(symbols[0].display_name);TEXT(symbols[0].contribution_id);OPT(symbols[0].rva);
    SET(symbols[0].binding,SymbolBinding::Local);SET(symbols[0].kind,SymbolKind::Data);OPT(symbols[0].size);
    TEXT(symbols[0].type_id);TEXT(symbols[0].catalog_id);TEXT(symbols[0].provenance);
    TEXT(references[0].id);TEXT(references[0].contribution_id);NUM(references[0].source.value);SET(references[0].kind,RelocationKind::Rel32);
    TEXT(references[0].target_id);NUM(references[0].addend);OPT(references[0].observed_target);
    SET(references[0].state,ReferenceState::Unresolved);TEXT(references[0].provenance);
    TEXT(types[0].id);TEXT(types[0].name);OPT(types[0].size);OPT(types[0].alignment);TEXT(types[0].bundle);
    SET(diagnostics[0].severity,Severity::Error);TEXT(diagnostics[0].code);TEXT(diagnostics[0].entity_id);
    TEXT(diagnostics[0].module_id);TEXT(diagnostics[0].message);
    TEXT(fold_groups[0].id);TEXT(fold_groups[0].body_symbol_id);TEXT(fold_groups[0].contribution_id);NUM(fold_groups[0].start.value);
    NUM(fold_groups[0].size);TEXT(fold_groups[0].evidence_id);TEXT(fold_groups[0].provenance);TEXT(fold_groups[0].verification_digest);
    TEXT(fold_members[0].id);TEXT(fold_members[0].group_id);TEXT(fold_members[0].declaration_key);TEXT(fold_members[0].name);TEXT(fold_members[0].scope);
    SET(fold_members[0].binding,SymbolBinding::Local);NUM(fold_members[0].size);SET(fold_members[0].name_evidence,NameEvidence::Inferred);
    SET(fold_members[0].declaration,DeclarationStatus::Verified);TEXT(fold_members[0].evidence_id);TEXT(fold_members[0].provenance);
    TEXT(comparison_units[0].id);TEXT(comparison_units[0].module_id);TEXT(comparison_units[0].name);TEXT(comparison_units[0].object_path);
    TEXT(comparison_units[0].translation_unit);TEXT(comparison_units[0].source_view);TEXT(comparison_units[0].provenance);
    TEXT(fold_emissions[0].id);TEXT(fold_emissions[0].member_id);TEXT(fold_emissions[0].unit_id);TEXT(fold_emissions[0].source_view);
    SET(fold_emissions[0].enabled,false);SET(fold_emissions[0].required,true);TEXT(fold_emissions[0].provenance);
    TEXT(fold_choices[0].id);TEXT(fold_choices[0].reference_id);TEXT(fold_choices[0].unit_id);SET(fold_choices[0].context,FoldSourceContext::Member);
    TEXT(fold_choices[0].source_id);TEXT(fold_choices[0].target_member_id);TEXT(fold_choices[0].evidence_id);TEXT(fold_choices[0].provenance);
    TEXT(extra_tables[0].path);TEXT(extra_tables[0].header[0]);TEXT(extra_tables[0].rows[0][0]);TEXT(extra_tables[0].rows[0][1]);
    TEXT(extra_tables[1].rows[0][0]);TEXT(extra_tables[1].rows[0][1]);TEXT(extra_tables[1].rows[0][2]);TEXT(extra_tables[1].rows[0][3]);
    TEXT(extra_tables[1].rows[0][4]);TEXT(extra_tables[1].rows[0][5]);TEXT(extra_tables[1].rows[1][5]);
    changed(p,[](Project& q){q.required_features["feature1"]=3;},"feature version");
    changed(p,[](Project& q){q.required_features.erase("feature1");q.required_features["feature3"]=1;},"feature name");
    changed(p,[](Project& q){q.required_features.erase("feature1");},"feature count");
#define ORDER(field) changed(p,[](Project& q){std::swap(q.field[0],q.field[1]);},#field " order"); \
    changed(p,[](Project& q){q.field.pop_back();},#field " count"); \
    changed(p,[](Project& q){q.field.push_back(q.field.front());},#field " multiplicity")
    ORDER(sections);ORDER(modules);ORDER(contributions);ORDER(symbols);ORDER(references);ORDER(types);ORDER(diagnostics);
    ORDER(fold_groups);ORDER(fold_members);ORDER(comparison_units);ORDER(fold_emissions);ORDER(fold_choices);ORDER(extra_tables);
    ORDER(extra_tables[0].header);ORDER(extra_tables[0].rows);ORDER(extra_tables[0].rows[0]);
    changed(p,[](Project& q){q.extra_tables[1].rows[0][5]="{\"descriptor\":[2,1]}";},"descriptor array order");
    changed(p,[](Project& q){q.extra_tables[1].rows[1].clear();},"empty row vs empty cells");
    changed(p,[](Project& q){q.symbols[0].size=std::numeric_limits<std::uint64_t>::max();},"wide optional numeric");
    SET(references[0].addend,std::numeric_limits<std::int64_t>::min());
    SET(references[0].addend,std::numeric_limits<std::int64_t>::max());SET(references[0].addend,3);
    changed(p,[](Project& q){q.name="ab";q.id="c";},"first concatenation boundary");
    auto left=p,right=p;left.id="ab";left.name="c";right.id="a";right.name="bc";
    require(key(left)!=key(right),"string lengths were not framed");
    right=left;right.name.push_back('\0');require(key(left)!=key(right),"raw NUL lost");
    auto ignored=p;ignored.root="different-root";require(key(ignored)==key(p),"root exclusion changed");
    ignored=p;ignored.files={{"unsupported/unknown.raw","deliberately not parsed"}};require(key(ignored)==key(p),"files exclusion changed");
    ignored=p;ignored.digest="wrong bookkeeping digest";require(key(ignored)==key(p),"digest exclusion changed");
    ignored=p;ignored.references[0].file="other-location.csv";require(key(ignored)==key(p),"reference.file exclusion changed");
    ignored=p;ignored.references[0].line=999;require(key(ignored)==key(p),"reference.line exclusion changed");
#undef TEXT
#undef NUM
#undef SET
#undef OPT
#undef ORDER
}
// Independent contiguous framing of an empty native model checks streaming SHA
// block/tail handling against the established image hashing implementation.
std::string empty_expected(const Project& p) {
    std::string out;
    const auto word=[&](std::uint64_t n){for(unsigned i=0;i<8;++i)out.push_back(static_cast<char>(n>>(8*i)));};
    const auto text=[&](std::string_view s){out+='S';word(s.size());out.append(s);};
    const auto record=[&](std::string_view s){out+='R';text(s);};
    const auto number=[&](std::uint64_t n){out+='U';word(n);};
    text("diffzilla/switch-proof-input/v1");record("project");text(p.id);text(p.name);number(p.schema_version);
    record("image");text(p.image.id);text(p.image.name);text(p.image.sha256);number(p.image.image_base);number(p.image.image_size);
    for(auto family:{"required_features","sections","modules","contributions","symbols","references","types","diagnostics",
        "fold_groups","fold_members","comparison_units","fold_emissions","fold_choices","extra_tables"}) {
        out+='V';text(family);word(0);
    }
    return sha256(out);
}
void streaming_and_budgets() {
    for(std::size_t length=0;length<=256;++length) {Project p;p.name=std::string(length,'x');require(key(p)==empty_expected(p),"stream SHA block/tail mismatch");}
    Project p;p.name=std::string(4096,'x');require(key(p)==empty_expected(p),"maximum field streaming mismatch");
    p.name+='x';
    try{key(p);throw std::runtime_error("4096 field bound lost");}catch(const detail::SwitchProofLimit&){}
    p=fixture();detail::SwitchProofBudget budget;budget.steps=123;budget.owner_steps=262144;budget.staging=100;budget.retained=100;
    const auto first=detail::switch_proof_input_key(p,budget);const auto steps=budget.steps,staging=budget.staging,retained=budget.retained;
    require(steps>123 && staging>100 && retained>100 && budget.owner_steps<262144,"key phase reset aggregate counters");
    require(detail::switch_proof_input_key(p,budget)==first && budget.steps>steps && budget.staging>staging && budget.retained>retained,
        "repeated key build lost real work charges");
    require(budget.key_builds==2,"key-build receipts missing");
    budget.steps=16777216;
    try{detail::switch_proof_input_key(p,budget);throw std::runtime_error("aggregate steps limit ignored");}catch(const detail::SwitchProofLimit&){}
    detail::SwitchProofBudget staging_budget;staging_budget.staging=128u*1024*1024;
    try{detail::switch_proof_input_key(p,staging_budget);throw std::runtime_error("staging limit ignored");}catch(const detail::SwitchProofLimit&){}
    detail::SwitchProofBudget retained_budget;retained_budget.retained=64u*1024*1024;
    try{detail::switch_proof_input_key(p,retained_budget);throw std::runtime_error("retained limit ignored");}catch(const detail::SwitchProofLimit&){}
    std::stop_source stop;stop.request_stop();NativeTaskControl control{stop.get_token()};
    detail::SwitchProofBudget cancelled_budget;cancelled_budget.control=&control;
    try{detail::switch_proof_input_key(p,cancelled_budget);throw std::runtime_error("key cancellation ignored");}catch(const TaskCancelled&){}
    Project large;large.extra_tables={{"arbitrary.csv",{"id","kind","detail"},{}}};
    large.extra_tables[0].rows.assign(100000,{"id","kind","", "raw", "value", "x"});
    detail::SwitchProofBudget large_budget;const auto large_key=detail::switch_proof_input_key(large,large_budget);
    require(large_key.size()==64 && large_budget.steps>=100000 && large_budget.steps<150000,"100k small rows charged per cell or not charged");
    require(large_budget.staging<2048 && large_budget.retained<256,"key memory grew with full model size");
    large.extra_tables[0].rows.back().back()="changed";require(key(large)!=large_key,"last large-model cell omitted");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"coverage", coverage},
        {"streaming_and_budgets", streaming_and_budgets},
    });
}
