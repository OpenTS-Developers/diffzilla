#include "diff_emission_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "test_case.hpp"
#include <chrono>
#include <iostream>

namespace {
using namespace diffzilla;namespace d=diffzilla::diff;using Json=nlohmann::json;
using testing::diff_test::signature;using testing::diff_test::source_signature;
void require(bool ok,const std::string& why){diffzilla::test::need(ok,why);}
auto& by_id(auto& rows,std::string_view id){
    for(auto& row:rows)if(row.id==id)return row;
    throw std::runtime_error("Missing fixture identity: "+std::string(id));
}
using Objects=std::map<std::string,d::Object>;
struct Frame {Json values=Json::object();std::map<std::string,d::SymbolInput> inputs;};
struct Matrix {
    ProjectSnapshot snapshot;std::shared_ptr<const PeImage> image;ProjectEditor oracle;detail::RevisionEditor native;Listing listing;
    std::vector<std::string> selectors;std::map<std::string,std::filesystem::path> paths;Objects objects;
    std::map<std::string,d::SymbolInput> decorated;
    struct Retained {ProjectReadView model;Json values;};std::vector<Retained> retained;
    std::size_t checks=0,export_agreements=0,blocked_units=0,refusals=0,reused=0;
    Matrix(const std::filesystem::path& root,PeImage source,std::vector<std::string> selected,
        std::map<std::string,std::filesystem::path> files):snapshot(load_project_snapshot(root)),
        image(std::make_shared<const PeImage>(std::move(source))),oracle(snapshot),native(snapshot),listing(native.draft(),image.get()),
        selectors(std::move(selected)),paths(std::move(files)){
        for(const auto& [unit,path]:paths)objects.emplace(unit,d::load_coff(path));
    }
    Frame observe(const ProjectReadView& model,Listing& view,const Objects& captured,bool cached){
        const auto before=model.work_stats().legacy_materializations;Frame frame;
        for(const auto& id:selectors){
            Json result=Json::object();
            try{
                auto target=d::project_symbol_input(model,*image,view,id,{},nullptr,true);
                const auto unit=d::symbol_unit(model,target);result["target"]=signature(target);result["unit"]=unit;
                if(!target.references.empty())result["first_target"]=target.references.front().target_name;
                frame.inputs.emplace(id,target);
                const auto file=captured.find(unit);
                if(file==captured.end())result["pair_error"]="No captured object for this unit";
                else try{
                    const auto pair=d::select_base_pair(file->second,model,target);
                    auto base=d::read_rebuilt_symbol(file->second,pair.index);d::resolve_reference_addresses(base,model,nullptr,unit);
                    if(cached){
                        const auto key=unit+":"+std::to_string(pair.index);
                        auto saved=decorated.find(key);
                        if(saved==decorated.end())saved=decorated.emplace(key,d::read_rebuilt_symbol(file->second,pair.index)).first;
                        d::resolve_reference_addresses(saved->second,model,nullptr,unit);
                        require(signature(saved->second)==signature(base),"Cached base decoration retained an old routing state");
                    }
                    const auto options=d::configured_options(model.diff_configuration());
                    result["base"]=signature(base);result["result"]=signature(d::compare(target,base,options));
                    result["pair_rule"]=d::pairing_rule_label(pair.rule);result["options"]=signature(options);
                    result["object_sha256"]=file->second.sha256();
                }catch(const ValidationError& e){result["pair_error"]=e.what();}
            }catch(const ValidationError& e){result["error"]=e.what();}
            frame.values[id]=std::move(result);
        }
        require(before==model.work_stats().legacy_materializations,"Replay preview materialized a mapping");return frame;
    }
    Json check(std::string_view label){
        listing.reset(native.draft(),image.get());reused+=listing.stats().reused_derived_state?1:0;
        const auto actual=observe(native.draft(),listing,objects,true);
        const auto full=ProjectReadView::retain(oracle.retain_revision());Listing fresh(full,image.get());Objects reloaded;
        for(const auto& [unit,path]:paths){auto object=d::load_coff(path);require(object.sha256()==objects.at(unit).sha256(),"Captured object changed");reloaded.emplace(unit,std::move(object));}
        const auto expected=observe(full,fresh,reloaded,false);
        require(source_signature(native.draft())==source_signature(full),"Replay source/configuration identity differs");
        require(actual.values==expected.values,std::string(label)+" retained/fresh mismatch\nretained="+actual.values.dump()+"\nfresh="+expected.values.dump());
        require(native.undo_labels()==oracle.undo_labels()&&native.redo_labels()==oracle.redo_labels()
            &&native.is_dirty()==oracle.is_dirty(),"Replay histories differ");
        // Separate producer agreement: clean target scopes must compare with
        // freshly emitted current units, rather than only with each other.
        Objects emitted;std::set<std::string> blocked;
        for(const auto& [id,target]:actual.inputs){
            if(!target.diagnostics.empty())continue;
            const auto unit=d::symbol_unit(full,target);
            if(blocked.contains(unit))continue;
            if(!emitted.contains(unit))try{
                const auto artifact=emit_coff(prepare_unit_export(oracle.draft(),unit,*image).plan);
                emitted.emplace(unit,d::parse_coff(artifact.bytes));
            }catch(const ValidationError&){blocked.insert(unit);++blocked_units;continue;}
            const auto& object=emitted.at(unit);const auto pair=d::select_base_pair(object,full,target);
            auto base=d::read_rebuilt_symbol(object,pair.index);d::resolve_reference_addresses(base,full,nullptr,unit);
            const auto compared=d::compare(target,base,d::configured_options(full.diff_configuration()));
            require(compared.complete&&compared.strict_percent==100,std::string(label)+" disagrees with current export: "+id);
            ++export_agreements;
        }
        ++checks;if(retained.size()<32)retained.push_back({native.draft(),actual.values});return actual.values;
    }
    void callback(const std::string& label,const std::function<void(Project&)>& edit){
        std::optional<std::string> a,b;bool changed_a=false,changed_b=false;
        try{changed_a=native.apply(label,edit);}catch(const ValidationError& e){a=e.what();}
        try{changed_b=oracle.apply(label,edit);}catch(const ValidationError& e){b=e.what();}
        require(a==b&&(a||changed_a==changed_b),"Callback admission differs: "+label);refusals+=a.has_value();check(label);
    }
    void replay(bool undo){require((undo?native.undo():native.redo())==(undo?oracle.undo():oracle.redo()),"Replay availability differs");check(undo?"Undo":"Redo");}
    void deep_replay(const Json& original){
        require(signature(native.prepare_save("Parity save"))==signature(oracle.prepare_save("Parity save")),"Prepared save differs");
        while(native.can_undo())replay(true);require(check("Restored")==original,"Undo did not restore original input");
        while(native.can_redo())replay(false);
        while(native.can_undo())replay(true);require(check("Restored again")==original,"Deep replay did not restore original input");
        for(const auto& saved:retained){Listing old(saved.model,image.get());require(observe(saved.model,old,objects,false).values==saved.values,"Retained old routing/layout input changed");}
        require(load_project_snapshot(snapshot.project().root).project().digest==snapshot.project().digest,"Replay changed saved mapping");
    }
    Json receipt()const{
        const auto work=native.work();return {{"checks",checks},{"scopes",selectors.size()},{"retained_checks",retained.size()},
            {"export_agreements",export_agreements},{"blocked_unit_attempts",blocked_units},{"admission_refusals",refusals},{"reused_listing_resets",reused},
            {"native_applies",work.native_applies},{"native_replays",work.native_replays},{"fallback_applies",work.fallback_applies},
            {"fallback_replays",work.fallback_replays},{"materializations",work.materializations}};
    }
};
Json folded(const std::filesystem::path& directory){
    require(std::filesystem::create_directory(directory),"Cannot create folded replay directory");testing::DiffRoutingFixture fixture(directory);
    std::vector<std::string> selected;for(const auto& e:fixture.project.fold_emissions)selected.push_back(e.id);
    for(const auto* id:{"incoming","data-symbol","caller","target","removed-identity"})selected.emplace_back(id);
    Matrix m(fixture.root,load_pe(fixture.image_path),selected,{{"unit-a",fixture.package/"objects/unit.obj"},{"unit-b",fixture.package/"objects/other.obj"}});
    const auto initial=m.check("Initial folded state");require(m.export_agreements==10,"Initial folded export scopes were not all checked");
    require(initial.at("caller-b-copy").at("first_target")=="_target-b","Initial emission override missing");
    const auto change=[&](const std::string& label,const std::function<void(Project&)>& edit,bool verify=true){
        m.callback(label,[&](Project& p){edit(p);if(verify)testing::DiffRoutingFixture::reverify(p,*m.image);});
    };
    change("Remove emission override",[](Project& p){std::erase_if(p.fold_choices,[](const auto& c){return c.id=="caller-b-override";});});
    require(m.check("Member default").at("caller-b-copy").at("first_target")=="_target-a","Member default did not replace the emission override");
    change("Rename reviewed target",[](Project& p){by_id(p.fold_members,"target-a").name="_RenamedTarget";});
    require(m.check("Renamed role").at("caller-a-copy").at("first_target")=="_RenamedTarget","Reviewed target rename remained stale");
    change("Make target local",[](Project& p){auto& member=by_id(p.fold_members,"target-a");member.binding=SymbolBinding::Local;member.scope="src/a.cpp";});
    require(!m.check("Unavailable local role").at("caller-b-copy").at("result").at("complete").get<bool>(),"Foreign local target silently became external");
    m.replay(true);
    change("Revoke target proof",[](Project& p){by_id(p.fold_groups,"targets").verification_digest.clear();},false);
    require(!m.check("Revoked target role").at("caller-a-copy").at("result").at("complete").get<bool>(),"Revoked target proof was reused");
    change("Verify current roles",[](Project&){});
    change("Disable caller occurrence",[](Project& p){by_id(p.fold_emissions,"caller-b-copy").enabled=false;});
    require(m.check("Disabled occurrence").at("caller-b-copy").contains("error"),"Disabled stable occurrence fell back to a name");
    m.replay(true);
    change("Change unit parent module",[](Project& p){by_id(p.comparison_units,"unit-a").module_id="other";});
    change("Restore unit parent module",[](Project& p){by_id(p.comparison_units,"unit-a").module_id="unit";});
    change("Remove canonical incoming role",[](Project& p){std::erase_if(p.fold_choices,[](const auto& c){return c.id=="incoming-route";});});
    require(!m.check("Missing canonical role").at("incoming").at("result").at("complete").get<bool>(),"Missing canonical role was inferred");
    m.deep_replay(initial);require(m.blocked_units>0&&m.reused>0,"Fold matrix skipped blocked units or reader reuse");return m.receipt();
}
struct LayoutFixture {Project project;PeImage image;std::filesystem::path root,object;};
LayoutFixture layout_fixture(const std::filesystem::path& directory){
    require(std::filesystem::create_directory(directory),"Cannot create allocation replay directory");testing::DiffFixture fixture(directory,true);
    auto bytes=read_binary(fixture.image_path);testing::put32(bytes,0x201,0x402014);testing::put32(bytes,0x410,0x402000);
    auto image=parse_pe(bytes);auto project=fixture.project;project.image.sha256=image.sha256();
    project.modules.push_back({"other","Other","other.obj","modules/other.toml"});
    const auto section=std::ranges::find_if(project.sections,[](const auto& s){return s.start.value==0x2000;})->id;
    project.contributions.push_back({"data","unit",section,Rva{0x2000},24,SectionKind::ReadOnlyData,4});
    project.symbols.erase(project.symbols.begin()+1);
    project.symbols.push_back({"packet","_Packet",{},"data",Rva{0x2000},SymbolBinding::External,SymbolKind::Data});
    project.symbols.push_back({"tail-data","_Tail",{},"data",Rva{0x2010},SymbolBinding::External,SymbolKind::Data});
    project.references.front().target_id="anchor:data";project.references.front().addend=20;project.references.front().observed_target=Rva{0x2014};
    project.references.push_back({"slot","data",Rva{0x2010},RelocationKind::Dir32,"anchor:data",0,Rva{0x2000}});
    const auto root=directory/"layout-project",object=directory/"layout.obj";save_project_new(project,root);
    const auto artifact=emit_coff(prepare_unit_export(project,"unit",image).plan);
    {std::ofstream output(object,std::ios::binary);output.exceptions(std::ios::badbit|std::ios::failbit);
     output.write(reinterpret_cast<const char*>(artifact.bytes.data()),static_cast<std::streamsize>(artifact.bytes.size()));output.close();}
    return {project,std::move(image),root,object};
}
Json allocations(const std::filesystem::path& directory){
    const auto fixture=layout_fixture(directory);Matrix m(fixture.root,fixture.image,{"entry","packet","tail-data"},{{"unit",fixture.object}});
    const auto initial=m.check("Initial allocation state");
    const auto split=[&](const SplitRequest& request){
        StableId a,b;std::optional<std::string> e,f;
        try{a=m.native.split_contribution("Split allocation",request);}catch(const ValidationError& error){e=error.what();}
        try{m.oracle.apply("Split allocation",[&](Project& p){Project before;before.sections=p.sections;before.contributions=p.contributions;
            b=split_contribution(p,request);check_allocation_changes(before,p);});}catch(const ValidationError& error){f=error.what();}
        require(e==f&&(e||a==b),"Allocation split admission differs");m.refusals+=e.has_value();m.check("Split allocation");
    };
    split({"data",Rva{0x2012},"bad",{}});require(m.refusals==1,"Straddling field split was not refused");
    split({"data",Rva{0x2008},"tail",{}});
    const auto rebound=rebind_project_reference(m.oracle.draft(),"field","anchor:tail");
    require(rebound.addend==12,"Explicit anchor rebind lost its intended destination");
    require(m.native.replace_references("Rebind to tail",{rebound})==m.oracle.apply("Rebind to tail",[&](Project& p){p.references.front()=rebound;}),"Reference rebind admission differs");m.check("Rebound anchor");
    const auto update=[&](const char* label,const std::function<void(Contribution&)>& edit){
        auto replacement=by_id(m.oracle.draft().contributions,"tail");edit(replacement);
        const bool a=m.native.update_contribution(label,replacement,false);const bool b=m.oracle.apply(label,[&](Project& p){
            Project before;before.sections=p.sections;before.contributions=p.contributions;update_contribution(p,replacement);check_allocation_changes(before,p);});
        require(a==b,"Allocation update admission differs");m.check(label);
    };
    update("Change tail storage",[](Contribution& c){c.kind=SectionKind::Data;});
    require(!m.check("Changed placement").at("tail-data").at("result").at("placement").get<bool>(),"Storage change was not reported");
    update("Move tail to another module",[](Contribution& c){c.module_id="other";});
    require(m.check("Foreign tail").at("tail-data").at("unit")=="other","Changed allocation owner remained stale");
    update("Return tail to original module",[](Contribution& c){c.module_id="unit";});
    update("Restore tail storage",[](Contribution& c){c.kind=SectionKind::ReadOnlyData;});
    require(m.native.merge_contributions("Merge tail","data","tail")==m.oracle.apply("Merge tail",[](Project& p){merge_contributions(p,"data","tail");}),"Merge admission differs");
    require(m.check("Merged allocation")==initial,"Merge did not restore original allocation expressions");
    const auto native_work=m.native.work();require(native_work.materializations==0&&native_work.fallback_applies==0,"Ordinary allocation edits materialized a mapping");
    m.deep_replay(initial);auto receipt=m.receipt();receipt["native_phase_materializations"]=native_work.materializations;
    receipt["native_phase_applies"]=native_work.native_applies;return receipt;
}

Json image_replacement(const std::filesystem::path& directory){
    require(std::filesystem::create_directory(directory),"Cannot create image replay directory");testing::DiffFixture fixture(directory);
    auto original_bytes=read_binary(fixture.image_path);original_bytes[0x40c]=std::byte{0x31};
    auto changed_bytes=original_bytes;changed_bytes[0x201]=std::byte{7};changed_bytes[0x40c]=std::byte{0x5a};
    auto original=std::make_shared<const PeImage>(parse_pe(original_bytes));
    auto identical=std::make_shared<const PeImage>(parse_pe(original_bytes));
    auto changed=std::make_shared<const PeImage>(parse_pe(changed_bytes));
    auto project=fixture.project;project.image.sha256=original->sha256();
    const auto section=std::ranges::find_if(project.sections,[](const auto& s){return s.start.value==0x2000;})->id;
    project.contributions.push_back({"data","unit",section,Rva{0x2000},16,SectionKind::ReadOnlyData,4});
    project.symbols.push_back({"payload","_Payload",{},"data",Rva{0x2000},SymbolBinding::External,SymbolKind::Data});
    const auto root=directory/"original-project";save_project_new(project,root);
    const auto snapshot=load_project_snapshot(root);const auto model=ProjectReadView::retain(ProjectRevision(snapshot));
    auto replacement=project;replacement.image.sha256=changed->sha256();const auto changed_root=directory/"changed-project";
    save_project_new(replacement,changed_root);const auto next_snapshot=load_project_snapshot(changed_root);const auto next=ProjectReadView::retain(ProjectRevision(next_snapshot));
    require(model.id()==next.id()&&model.image().sha256!=next.image().sha256,"Image control did not retain mapping identity across different bytes");
    const auto make_object=[](const Project& p,const PeImage& image){return d::parse_coff(emit_coff(prepare_unit_export(p,"unit",image).plan).bytes);};
    const auto original_object=make_object(project,*original);const auto changed_object=make_object(replacement,*changed);
    auto listing=std::make_unique<Listing>(model,original.get());
    std::map<std::string,d::SymbolInput> cached;
    for(const auto* id:{"entry","payload"}){
        auto input=d::project_symbol_input(model,*original,*listing,id,{},nullptr,true);
        cached.emplace(id,d::read_rebuilt_symbol(original_object,d::select_base_symbol(original_object,model,input)));
    }
    std::size_t states=0,refusals=0,changed_verdicts=0;
    const auto observe=[&](const ProjectReadView& view,const std::shared_ptr<const PeImage>& image,const d::Object& current){
        listing->reset(view,image.get());Listing fresh(view,image.get());
        // Populate decode and row caches as well as the diff's per-symbol indexes.
        const auto actual_page=listing->page(Rva{0x1000},16),fresh_page=fresh.page(Rva{0x1000},16);
        require(actual_page.rows.size()==fresh_page.rows.size(),"Image reset retained stale decoded row count");
        for(std::size_t i=0;i<actual_page.rows.size();++i){const auto& a=actual_page.rows[i];const auto& b=fresh_page.rows[i];
            require(a.start==b.start&&a.end==b.end&&a.bytes==b.bytes&&a.text==b.text&&a.kind==b.kind,"Image reset retained stale disassembly");}
        Json observation=Json::object();const auto work=view.work_stats().legacy_materializations;
        for(const auto* id:{"entry","payload"}){
            const auto target=d::project_symbol_input(view,*image,*listing,id,{},nullptr,true);
            const auto full=d::project_symbol_input(view,*image,fresh,id,{},nullptr,true);
            require(signature(target)==signature(full),"Image reset retained stale target bytes");
            auto& base=cached.at(id);d::resolve_reference_addresses(base,view,nullptr,"unit");
            auto fresh_base=d::read_rebuilt_symbol(original_object,d::select_base_symbol(original_object,view,full));
            d::resolve_reference_addresses(fresh_base,view,nullptr,"unit");
            const auto result=d::compare(target,base),expected=d::compare(full,fresh_base);
            require(signature(base)==signature(fresh_base)&&signature(result)==signature(expected),"Image reset retained stale comparison");
            auto rebuilt=d::read_rebuilt_symbol(current,d::select_base_symbol(current,view,target));
            d::resolve_reference_addresses(rebuilt,view,nullptr,"unit");const auto agreement=d::compare(target,rebuilt);
            require(agreement.complete&&agreement.strict_percent==100,"Replacement image disagrees with its current export");
            const bool is_changed=image->sha256()!=original->sha256();
            require(result.complete&&(is_changed?result.strict_percent<100:result.strict_percent==100),"Image replacement did not change the frozen-object verdict");
            changed_verdicts+=is_changed;observation[id]=Json{{"target",signature(target)},{"result",signature(result)}};
        }
        require(work==view.work_stats().legacy_materializations,"Image preview materialized a mapping");++states;return observation;
    };
    const auto baseline=observe(model,original,original_object);
    require(observe(model,identical,original_object)==baseline,"Same-content image capability changed comparison");
    const auto changed_baseline=observe(next,changed,changed_object);
    for(unsigned i=0;i<8;++i){require(observe(model,i%2?original:identical,original_object)==baseline,"Original image did not recover");
        require(observe(next,changed,changed_object)==changed_baseline,"Changed image did not recover");}
    // Both reset and direct capture must reject the mismatched image/model tuple.
    for(const auto& [view,image]:std::vector<std::pair<ProjectReadView,std::shared_ptr<const PeImage>>>{{model,changed},{next,original}}){
        bool refused=false;try{listing->reset(view,image.get());}catch(const ValidationError&){refused=true;}require(refused,"Listing accepted a mismatched image");++refusals;
        bool unusable=false;try{(void)listing->page(Rva{0x1000},1);}catch(const ValidationError&){unusable=true;}require(unusable,"Failed reset left a usable old Listing");
        Listing valid(view,view.image().sha256==original->sha256()?original.get():changed.get());refused=false;
        try{(void)d::project_symbol_input(view,*image,valid,"entry",{},nullptr,true);}catch(const ValidationError&){refused=true;}
        require(refused,"Capture accepted a mismatched image");++refusals;
    }
    require(observe(model,original,original_object)==baseline,"Valid reset failed after image refusal");
    require(observe(next,changed,changed_object)==changed_baseline,"Changed reset failed after image refusal");
    // A reconstructed image capability must remain usable after the previous
    // capability is released. Listing's retained decode cache owns its values.
    listing->reset(model,identical.get());original.reset();
    const auto final=d::project_symbol_input(model,*identical,*listing,"entry",{},nullptr,true);
    require(signature(final)==baseline.at("entry").at("target"),"Same-hash replacement borrowed released image state");
    require(load_project_snapshot(root).project().digest==snapshot.project().digest&&load_project_snapshot(changed_root).project().digest==next_snapshot.project().digest,"Image checks changed canonical metadata");
    return Json{{"checks",states},{"scopes",2},{"changed_frozen_object_verdicts",changed_verdicts},{"identity_refusals",refusals},{"materializations",0}};
}
}
int main(int argc,char** argv){
    using diffzilla::test::TempDir;
    return diffzilla::test::run(argc,argv,{
        {"folds",[]{TempDir root("diffzilla-diff-invalidation");std::cout<<folded(root.path()/"folds").dump(2)<<'\n';}},
        {"allocations",[]{TempDir root("diffzilla-diff-invalidation");std::cout<<allocations(root.path()/"allocations").dump(2)<<'\n';}},
        {"image_replacement",[]{TempDir root("diffzilla-diff-invalidation");std::cout<<image_replacement(root.path()/"images").dump(2)<<'\n';}},
    });
}
