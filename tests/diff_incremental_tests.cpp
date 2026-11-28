#include "diff_fixture.hpp"
#include "diff_test_signatures.hpp"
#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"
#include "test_case.hpp"

#include <array>
#include <chrono>
#include <iostream>
#include <random>

namespace {
using namespace diffzilla;
namespace d=diffzilla::diff;
using Json=nlohmann::json;
// Counts as a case check but keeps the bare message: the stale-filler control compares it exactly.
void require(bool value,std::string_view why) { diffzilla::test::count_check(); if(!value || diffzilla::test::detail_forced_failure())throw std::runtime_error(std::string(why)); }
const auto& by_id(const auto& rows,std::string_view id) {
    for(const auto& row:rows)if(row.id==id)return row;
    throw std::runtime_error("Missing test identity: "+std::string(id));
}
bool contains(const auto& rows,std::string_view id) { return std::ranges::any_of(rows,[&](const auto& row){return row.id==id;}); }
using testing::diff_test::signature;
using testing::diff_test::source_signature;
struct Paths { std::filesystem::path project,image,object;std::string symbol; };
struct Runner {
    Paths paths;ProjectSnapshot snapshot;PeImage image;ProjectEditor oracle;detail::RevisionEditor native;
    d::Object object;Listing listing;std::size_t base_index=0;
    ProjectSymbol selected,referenced;ProjectReference original_ref;std::string unit;d::SymbolInput decorated;
    struct Retained { ProjectReadView model;Json observation; };
    std::vector<Retained> retained;std::size_t checks=0,reused=0,changed_reused=0;
    bool require_filler=false;
    std::vector<std::string> previous_undo,previous_redo;
    explicit Runner(Paths value,bool filler=false):paths(std::move(value)),snapshot(load_project_snapshot(paths.project)),image(load_pe(paths.image)),
        oracle(snapshot),native(snapshot),object(d::load_coff(paths.object)),listing(native.draft(),&image),require_filler(filler) {
        const auto& rows=snapshot.project().symbols;std::size_t matches=0;
        for(const auto& symbol:rows)if(symbol.id==paths.symbol || symbol.name==paths.symbol) { selected=symbol;++matches; }
        require(matches==1 && selected.rva && selected.size && *selected.size>1,"Select one sized, allocated test function");
        const auto index=d::find_definition(object,selected.name);require(index.has_value(),"Initial compiler definition is missing");base_index=*index;
        const auto input=d::project_symbol_input(native.draft(),image,listing,selected.id,{},nullptr,true);
        require(!input.references.empty() && !input.references.front().native_id.empty(),"Test scope requires a mapped reference");
        original_ref=by_id(native.draft().references(),input.references.front().native_id);
        referenced=by_id(native.draft().symbols(),original_ref.target_id);
        require(referenced.id!=selected.id,"Test scope must refer to a different symbol");
        unit=d::symbol_unit(native.draft(),input);decorated=d::read_rebuilt_symbol(object,base_index);
        if(require_filler)require(!decorated.unreachable_filler.empty(),"Test scope has no independently derived filler");
    }
    Json observe(const ProjectReadView& model,Listing& view,const d::Object& rebuilt,bool check_decoration) {
        const auto before=model.work_stats().legacy_materializations;
        try {
            const auto target=d::project_symbol_input(model,image,view,selected.id,{},nullptr,true);
            const auto selected_unit=d::symbol_unit(model,target);auto base=d::read_rebuilt_symbol(rebuilt,base_index);
            if(require_filler)require(!base.unreachable_filler.empty(),"Fresh rebuilt input lost filler evidence");
            d::resolve_reference_addresses(base,model,nullptr,selected_unit);
            if(check_decoration) { d::resolve_reference_addresses(decorated,model,nullptr,selected_unit);
                require(signature(decorated)==signature(base),"Cached reference decoration retained an earlier revision"); }
            Json pair;try { pair=d::select_base_symbol(rebuilt,model,target); }catch(const ValidationError& error) { pair=Json{{"error",error.what()}}; }
            const auto options=d::configured_options(model.diff_configuration());const auto result=d::compare(target,base,options);
            require(before==model.work_stats().legacy_materializations,"Diff preview materialized the mapping");
            return Json{{"target",signature(target)},{"base",signature(base)},{"result",signature(result)},{"pair",pair},{"options",signature(options)}};
        } catch(const ValidationError& error) {
            require(before==model.work_stats().legacy_materializations,"Refused diff preview materialized the mapping");
            return Json{{"error",error.what()}};
        }
    }
    Json check(std::string_view label,bool retain=true) {
        const auto undo=native.undo_labels(),redo=native.redo_labels();
        const bool changed=undo!=previous_undo || redo!=previous_redo;
        listing.reset(native.draft(),&image);reused+=listing.stats().reused_derived_state?1U:0U;
        changed_reused+=changed && listing.stats().reused_derived_state?1U:0U;
        previous_undo=undo;previous_redo=redo;
        (void)listing.page(*selected.rva,16);
        const auto actual=observe(native.draft(),listing,object,true);
        const auto full_model=ProjectReadView::retain(oracle.retain_revision());
        require(native.draft().root()==full_model.root() && source_signature(native.draft())==source_signature(full_model),
            "Source identity, toolchain or configuration differs");Listing full(full_model,&image);
        (void)full.page(*selected.rva,16);const auto fresh=d::load_coff(paths.object);
        require(fresh.sha256()==object.sha256(),"Compiler artifact changed during parity test");
        const auto expected=observe(full_model,full,fresh,false);
        require(actual==expected,std::string(label)+" incremental/full mismatch\nnative="+actual.dump()+"\nfull="+expected.dump());
        require(native.undo_labels()==oracle.undo_labels() && native.redo_labels()==oracle.redo_labels()
            && native.is_dirty()==oracle.is_dirty(),"History state differs");
        ++checks;if(retain && retained.size()<16 && checks%13==0)retained.push_back({native.draft(),actual});
        return actual;
    }
    void typed(std::vector<Operation> ops,const std::string& label) {
        bool a=false,b=false;std::optional<std::string> left,right;
        try { a=native.apply(ops,label,{},&image).changed; }catch(const ValidationError& error) { left=error.what(); }
        try { b=apply_operations(oracle,ops,label,{},&image).changed; }catch(const ValidationError& error) { right=error.what(); }
        require(left.has_value()==right.has_value() && (left || a==b),"Native and full edit admission differs");check(label);
    }
    void name(const StableId& id,const std::string& value,const std::string& label) {
        SymbolPatch patch;patch.name=value;typed({SymbolOperation{id,EditMode::Update,patch}},label);
    }
    void reference(ProjectReference value,const std::string& label) {
        bool a=false,b=false;std::optional<std::string> left,right;
        try { a=native.replace_references(label,{value}); }catch(const ValidationError& error) { left=error.what(); }
        try { b=oracle.apply(label,[&](Project& p){*std::ranges::find(p.references,value.id,&ProjectReference::id)=value;}); }
        catch(const ValidationError& error) { right=error.what(); }
        require(left.has_value()==right.has_value() && (left || a==b),"Reference edit admission differs");check(label);
    }
    void config(unsigned option,const std::string& label) {
        DiffConfiguration value;
        if(option) {
            DiffConfiguration::Files files{{"diff.toml","schema_version=1\n[criteria]\n"+std::string(option==1
                ?"name=true\naddend=false\nstorage=false\nrelax_externals=false\n":option==2
                ?"name=false\nmapped_address=true\n":"name=false\ndata_value=true\n")}};
            if(option==4)files["diff/pairs.csv"]="id,unit,target,base_symbol\npair,"+unit+","+selected.id+",MissingBase\n";
            value=parse_diff_configuration(files);
        }
        const bool a=native.update_diff_configuration(label,value);
        const bool b=oracle.apply(label,[&](Project& p){p.diff_configuration=value;});require(a==b,"Configuration edit differs");check(label);
    }
    void neighbor(const std::string& label) {
        const std::string id="diff-incremental-neighbor";
        const bool exists=contains(native.draft().symbols(),id);require(exists==contains(oracle.draft().symbols,id),"Neighbor existence differs");
        if(exists) {
            const bool a=native.remove_symbol(label,id);const bool b=oracle.apply(label,[&](Project& p){remove_symbol(p,id);});require(a==b,"Neighbor removal differs");
        } else {
            auto value=selected;value.id=id;value.name="IncrementalNeighbor";value.kind=SymbolKind::Data;
            value.binding=SymbolBinding::Local;value.size=1;value.rva=Rva{selected.rva->value+static_cast<std::uint32_t>(*selected.size-1)};
            value.provenance.clear();value.catalog_id.clear();value.type_id.clear();
            const auto added=native.create_symbol(label,value);StableId expected;
            require(oracle.apply(label,[&](Project& p){expected=create_symbol(p,value);}),"Full neighbor creation was empty");
            require(added==expected,"Created neighbor identity differs");
        }
        check(label);
    }
    void replay(bool undo,const std::string& label) {
        require((undo?native.undo():native.redo())==(undo?oracle.undo():oracle.redo()),"Replay availability differs");check(label);
    }
    void alias(bool enabled) {
        const auto edit=[&](Project& p) {
            const std::string source="diff-incremental-observation",path="aliases/idrange-00000000-100000000.csv",id="diff-incremental-alias";
            auto sources=std::ranges::find(p.extra_tables,std::string("sources.csv"),&CsvDocument::path);
            if(enabled) {
                if(sources==p.extra_tables.end()) { p.extra_tables.push_back({"sources.csv",{"id","label","sha256","records"},{}});sources=std::prev(p.extra_tables.end()); }
                if(std::ranges::none_of(sources->rows,[&](const auto& row){return row[0]==source;}))
                    sources->rows.push_back({source,"One explicit compiler-linkage observation",object.sha256(),"1"});
            }
            auto table=std::ranges::find(p.extra_tables,path,&CsvDocument::path);
            if(enabled) {
                if(table==p.extra_tables.end()) { p.extra_tables.push_back({path,{"id","symbol","name","source","record"},{}});table=std::prev(p.extra_tables.end()); }
                table->rows.push_back({id,referenced.id,referenced.name,source,"1"});
            } else if(table!=p.extra_tables.end()) {
                std::erase_if(table->rows,[&](const auto& row){return row[0]==id;});if(table->rows.empty())p.extra_tables.erase(table);
            }
        };
        const auto label=enabled?"Add observed alias":"Remove observed alias";
        require(native.apply(label,edit)==oracle.apply(label,edit),"Alias edit differs");check(label);
    }
    Json run() {
        const auto initial=check("initial");std::mt19937 random(0x44494646U);std::array<unsigned,8> actions{};
        for(unsigned n=0;n<96;++n) {
            const auto action=random()%8;++actions[action];const auto label="seeded "+std::to_string(n);
            switch(action) {
            case 0:name(selected.id,random()%2?selected.name:"_MappedFunction",label);break;
            case 1:name(referenced.id,random()%2?referenced.name:"_MappedTarget",label);break;
            case 2: { SymbolPatch patch;if(random()%3==0)patch.size=ClearField{};
                else patch.size=std::uint64_t(1+random()%*selected.size);typed({SymbolOperation{selected.id,EditMode::Update,patch}},label);break; }
            case 3: { auto value=by_id(native.draft().references(),original_ref.id);value.state=static_cast<ReferenceState>(random()%3);reference(value,label);break; }
            case 4: { auto value=by_id(native.draft().references(),original_ref.id);value.addend=original_ref.addend+(static_cast<int>(random()%3)-1)*4;reference(value,label);break; }
            case 5:config(random()%5,label);break;
            case 6:neighbor(label);break;
            default:replay(random()%2!=0,label);break;
            }
            if(n%9==0 && native.can_undo()) { replay(true,"seed undo");replay(false,"seed redo"); }
        }
        require(std::ranges::all_of(actions,[](unsigned count){return count!=0;}),"Seed missed an edit family");
        const auto native_work=native.work();require(native_work.materializations==0 && native_work.fallback_applies==0
            && native_work.native_applies>0,"Common incremental edits flattened the project");
        require(signature(native.prepare_save("Compare save"))==signature(oracle.prepare_save("Compare save")),"Prepared save differs");
        const auto save_work=native.work();
        while(native.can_undo())replay(true,"undo all");require(check("restored")==initial,"Undo failed to restore initial diff");
        while(native.can_redo())replay(false,"redo all");
        while(native.can_undo())replay(true,"undo all again");
        require(check("restored again")==initial,"Deep replay failed to restore initial diff");
        name(referenced.id,"_MappedTarget","Mapping name error");
        const auto before_alias=native.work();require(before_alias.materializations==save_work.materializations
            && before_alias.fallback_replays==0,"Native replay or naming flattened the mapping");
        alias(true);
        const auto with_alias=check("alias mapping cause");require(with_alias.contains("result")
            && with_alias["result"]["strict"].get<double>()<100 && with_alias["result"]["code_only"]==100
            && with_alias["result"]["causes"].get<std::size_t>()>0,"Observed alias did not establish the mapping cause");
        retained.push_back({native.draft(),with_alias});
        alias(false);replay(true,"undo alias removal");replay(false,"redo alias removal");
        name(referenced.id,referenced.name,"Repair mapping name");
        for(const auto& saved:retained) { Listing old(saved.model,&image);
            require(observe(saved.model,old,object,false)==saved.observation,"Retained diff input changed after later edits"); }
        require(load_project_snapshot(paths.project).project().digest==snapshot.project().digest,"Read-only parity test changed saved metadata");
        require(changed_reused>0,"Parity test never exercised Listing reuse after a real history transition");
        return Json{{"checks",checks},{"retained_checks",retained.size()},{"reused_listing_resets",reused},
            {"changed_reused_listing_resets",changed_reused},{"seed",0x44494646U},{"seed_actions",actions},
            {"native_phase_materializations",native_work.materializations},{"native_applies",native_work.native_applies},
            {"native_replays",before_alias.native_replays},{"save_prepare_materializations",save_work.materializations-native_work.materializations},
            {"alias_phase_materializations",native.work().materializations-before_alias.materializations},
            {"not_covered",{"fold routing changes","contribution split/merge","image replacement","GUI delivery/focus","large-mapping latency"}},
            {"object_sha256",object.sha256()},{"unreachable_filler_spans",decorated.unreachable_filler.size()},
            {"require_unreachable_filler",require_filler},{"coverage",{"symbol names","symbol extents","reference decisions","reference arithmetic",
                "configuration and pairing","neighbor insert/delete","Undo/Redo","aliases and decoration","retained input lifetime"}}};
    }
};
Paths filler_paths(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory),"Cannot create filler fixture directory");
    testing::DiffFixture fixture(directory,true);auto bytes=read_binary(fixture.image_path);
    // These four bytes are inside a declared ten-byte function allocation,
    // after its RET. They must stay visible and byte-exact through replay.
    const std::array tail{std::byte{0x89},std::byte{0xc0},std::byte{0xcc},std::byte{0x90}};
    std::copy(tail.begin(),tail.end(),bytes.begin()+0x206);
    auto project=fixture.project;project.image.sha256=parse_pe(bytes).sha256();
    project.contributions.front().size=10;project.symbols.front().size=10;
    const auto root=directory/"filler-project";save_project_new(project,root);
    const auto write=[](const auto& path,const auto& data){
        std::ofstream output(path,std::ios::binary);output.exceptions(std::ios::badbit|std::ios::failbit);
        output.write(reinterpret_cast<const char*>(data.data()),static_cast<std::streamsize>(data.size()));
    };
    write(fixture.image_path,bytes);
    Section section{"code",".text",Rva{0x1000},1,SectionKind::Code,
        InitializedData{std::vector<std::byte>(bytes.begin()+0x200,bytes.begin()+0x20a)}};
    auto object=emit_coff(ExportPlan({section},
        {{"entry","Entry",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},10},
         {"external","_External",SymbolBinding::External,SymbolKind::Data,UndefinedSymbol{Rva{0x2000}},{}}},
        {{"field","code",1,RelocationKind::Dir32,"external",0}}));
    // Model the compiler's unique COMDAT allocation independently of its
    // declared function size. Ordinary sections do not receive this proof.
    std::uint32_t table=0;
    for(unsigned n=0;n<4;++n)table|=std::uint32_t(std::to_integer<unsigned char>(object.bytes[8+n]))<<(8*n);
    object.bytes[20+36+1]|=std::byte{0x10}; // IMAGE_SCN_LNK_COMDAT.
    object.bytes[table+18+14]=std::byte{1}; // Section auxiliary: no duplicates.
    write(fixture.object_path,object.bytes);
    return {root,fixture.image_path,fixture.object_path,"entry"};
}
}
int main(int argc,char** argv) {
    if(!diffzilla::test::runner_arguments(argc,argv)) {
        try {
            std::map<std::string,std::string> args;for(int n=1;n<argc;n+=2) { require(n+1<argc,"Missing argument value");args[argv[n]]=argv[n+1]; }
            require((args.size()==4 || (args.size()==5 && args.contains("--require-filler") && args.at("--require-filler")=="true"))
                && args.contains("--project") && args.contains("--image") && args.contains("--object") && args.contains("--symbol"),
                "Expected --project --image --object --symbol [--require-filler true]");
            std::cout<<Runner({args.at("--project"),args.at("--image"),args.at("--object"),args.at("--symbol")},
                args.contains("--require-filler")).run().dump(2)<<'\n';
            return 0;
        } catch(const std::exception& error) { std::cerr<<error.what()<<'\n';return 1; }
    }
    using diffzilla::test::TempDir;
    return diffzilla::test::run(argc,argv,{
        {"fixture_replay",[]{
            TempDir root("diffzilla-diff-incremental");
            testing::DiffFixture fixture(root.path(),true);
            std::cout<<Runner({fixture.root,fixture.image_path,fixture.object_path,"entry"}).run().dump(2)<<'\n';
        }},
        {"nonempty_filler_replay",[]{
            TempDir root("diffzilla-diff-incremental");
            Runner padded(filler_paths(root.path()/"filler"),true);
            require(padded.decorated.unreachable_filler==std::vector<d::FillerRange>{{6,4}},"Unexpected generated filler geometry");
            const auto original=padded.decorated.unreachable_filler;--padded.decorated.unreachable_filler.front().size;
            bool refused=false;
            try{(void)padded.check("Stale filler negative control",false);}
            catch(const std::runtime_error& error){
                if(std::string_view(error.what())!="Cached reference decoration retained an earlier revision")throw;
                refused=true;
            }
            padded.decorated.unreachable_filler=original;
            require(refused,"Parity oracle ignored stale nonempty filler");
            auto report=padded.run();
            report["stale_filler_control_refused"]=refused;
            std::cout<<report.dump(2)<<'\n';
        }},
    });
}
