#include "diff_emission_fixture.hpp"
#include "../src/diff_project.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;namespace d=diffzilla::diff;
const std::string left="?Check@?A0x1234abcd@@YAXXZ",right="?Check@?A0xABCD9876@@YAXXZ",other="?Check@?A0x98765432@@YAXXZ";
using ::diffzilla::test::require;
template<class F> void refuses(F&& work) {
    ::diffzilla::test::need(true, "Refusal helper reached"); bool failed=false;try{work();}catch(const ValidationError&){failed=true;}require(failed,"Ambiguous or missing pair was accepted"); }
d::Object rebuilt(const std::vector<std::string>& names)
{
    std::vector<Section> sections;std::vector<Symbol> symbols;
    for(std::size_t n=0;n<names.size();++n) {
        const auto id="code-"+std::to_string(n);
        sections.push_back({id,".text",Rva{0x1000+static_cast<std::uint32_t>(n)*16},1,SectionKind::Code,InitializedData{{
            std::byte{0xb8},std::byte{1},std::byte{0},std::byte{0},std::byte{0},std::byte{0xc3}}}});
        symbols.push_back({"symbol-"+std::to_string(n),names[n],SymbolBinding::External,SymbolKind::Function,DefinedSymbol{id,0},6});
    }
    return d::parse_coff(emit_coff(ExportPlan(sections,symbols,{})).bytes);
}
void tests(const std::filesystem::path& root)
{
    require(d::anonymous_namespace_key(left)==d::anonymous_namespace_key(right),"Anonymous namespace discriminator was not normalized");
    require(d::anonymous_namespace_key(left)!=d::anonymous_namespace_key("?Check@?A0xABCD9876@@YAHXZ"),"Other mangled bytes were dropped");
    for(const auto* name:{"?f@?A0x","?f@?A0x1234@@YAXXZ","?f@?A0x1234567z@@YAXXZ","?f@?A0x123456789@@YAXXZ",
        "?f?A0x12345678@@YAXXZ","__real@?A0x12345678@@","??_C@_0@?A0x12345678@@","User_float_name","$SG1234"})
        require(!d::anonymous_namespace_key(name),"Malformed, literal or ordinary spelling acquired a normalized key");
    std::stop_source stop;stop.request_stop();NativeTaskControl cancelled;cancelled.stop_token=stop.get_token();
    bool interrupted=false;try{(void)d::anonymous_namespace_key(left,&cancelled);}catch(const TaskCancelled&){interrupted=true;}
    require(interrupted,"Normalized-name parsing ignored cancellation");
    testing::DiffFixture fixture(root);ProjectEditor editor(load_project_snapshot(fixture.root));
    editor.apply("Original namespace",[](Project& p){p.symbols.front().name=left;});
    const auto image=load_pe(fixture.image_path);const auto object=rebuilt({right});
    auto model=ProjectReadView::retain(editor.retain_revision());Listing listing(model,&image);
    const auto input=d::project_symbol_input(model,image,listing,"entry");
    auto pair=d::select_base_pair(object,model,input);
    require(pair.rule==d::PairingRule::MsvcAnonymous && object.symbols()[pair.index].name==right,
        "Scoped mapping symbol did not select its normalized counterpart");
    require(input.name==left && d::read_symbol(object,pair.index).name==right,"Pairing rewrote a raw linkage name");
    require(d::select_base_pair(object,model,input,right).rule==d::PairingRule::Explicit,"Explicit pairing lost precedence");
    refuses([&]{(void)d::select_base_pair(object,model,input,"Missing");});
    refuses([&]{(void)d::select_base_pair(rebuilt({right,other}),model,input);});
    const auto exact=rebuilt({left,right});
    require(d::select_base_pair(exact,model,input).rule==d::PairingRule::Exact,"Exact spelling lost precedence over normalization");
    refuses([&]{(void)d::select_base_pair(rebuilt({"?Check@?A0xABCD9876@@YAHXZ"}),model,input);});
    ProjectEditor reserved(editor.base());
    reserved.apply("Reserve rebuilt definition",[&](Project& p){
        p.symbols.front().name=left;p.contributions.front().size=7;
        auto s=p.symbols.front();s.id="reserved";s.name="Other";s.rva=Rva{0x1006};s.size=1;p.symbols.push_back(s);
        p.diff_configuration=parse_diff_configuration({{"diff/pairs.csv","id,unit,target,base_symbol\npair,unit,reserved,"+right+"\n"}});
    });
    refuses([&]{(void)d::select_base_pair(object,ProjectReadView::retain(reserved.retain_revision()),input);});
    require(d::select_base_pair(object,ProjectReadView::retain(reserved.retain_revision()),input,right).rule==d::PairingRule::Explicit,
        "Explicit comparison could not override another saved decision");
    editor.apply("Same-unit collision",[](Project& p){
        p.contributions.front().size=7;auto s=p.symbols.front();s.id="second";s.name=other;s.rva=Rva{0x1006};s.size=1;p.symbols.push_back(s);
    });
    model=ProjectReadView::retain(editor.retain_revision());
    refuses([&]{(void)d::select_base_pair(object,model,input);});
    require(d::select_base_pair(object,model,input,right).rule==d::PairingRule::Explicit,"Reviewed pair could not override ambiguity");
    editor.apply("Other-unit namespace",[](Project& p){
        p.modules.push_back({"foreign","Foreign","foreign.obj","modules/foreign.toml"});p.contributions.front().size=6;
        auto owner=p.contributions.front();owner.id="foreign-code";owner.module_id="foreign";owner.rva=Rva{0x1006};owner.size=1;p.contributions.push_back(owner);
        p.symbols.back().contribution_id=owner.id;
    });
    model=ProjectReadView::retain(editor.retain_revision());
    require(d::select_base_pair(object,model,input).rule==d::PairingRule::MsvcAnonymous,"Another unit's discriminator blocked a local pair");
    editor.apply("Saved manual choice",[&](Project& p){p.diff_configuration=parse_diff_configuration({{"diff/pairs.csv",
        "id,unit,target,base_symbol\npair,unit,entry,"+right+"\n"}});});
    model=ProjectReadView::retain(editor.retain_revision());
    require(d::select_base_pair(object,model,input).rule==d::PairingRule::Saved,"Saved manual pairing lost precedence");
    require(editor.undo() && editor.undo() && editor.undo(),"Fixture history did not restore namespace-only mapping");
    const auto saved=commit_project_changes(editor.base(),editor.prepare_save("Save namespace"));editor.mark_saved(saved.snapshot);
    const auto packet=root/"package";(void)export_project(saved.snapshot,image,packet);
    const auto package=d::load_package(packet);const auto& symbol=package.select("unit","entry");
    require(package.select_base_pair(symbol,package.object("unit")).rule==d::PairingRule::PackageIdentity,"Captured package identity lost precedence");
    pair=package.select_base_pair(symbol,object);
    require(pair.rule==d::PairingRule::MsvcAnonymous && d::compare(package.input(symbol),package.read_base(symbol,object,pair.index)).strict_percent==100,
        "Package namespace pair did not preserve comparison input");
    refuses([&]{(void)package.select_base_pair(symbol,rebuilt({right,other}));});
    auto copied=symbol;refuses([&]{(void)package.select_base_pair(copied,object);});
    const auto folded=root/"folded";std::filesystem::create_directory(folded);
    testing::DiffEmissionFixture emissions(folded);
    auto folded_project=load_project_snapshot(emissions.root).project();
    folded_project.symbols.front().name=other;
    folded_project.fold_members[0].name=left;folded_project.fold_members[1].name=other;
    invalidate_fold_verification(folded_project);
    const auto proof=preview_fold_verification(folded_project,image,"group");
    require(proof.valid,"Renamed logical declarations lost their source proof");
    verify_fold(folded_project,image,"group",proof.dependency_digest);
    const auto folded_root=folded/"renamed";save_project_new(folded_project,folded_root);
    const auto folded_model=load_project_read_view(folded_root);
    Listing folded_listing(folded_model,&image);
    const auto logical=d::project_symbol_input(folded_model,image,folded_listing,"copy-a");
    require(d::select_base_pair(object,folded_model,logical).rule==d::PairingRule::MsvcAnonymous,
        "Withdrawn physical anchor or another unit blocked a logical pair");
    const auto collision=d::project_symbol_input(folded_model,image,folded_listing,"copy-b");
    refuses([&]{(void)d::select_base_pair(object,folded_model,collision);});
    auto a=d::read_symbol(object,pair.index),b=a;
    a.references={{1,6,4,left,0}};b.references={{1,6,4,right,0}};
    require(d::compare(a,b).strict_percent<100,"Normalized pairing silently relaxed strict relocation names");
}
}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root; tests(root.path()); }},
    });
}
