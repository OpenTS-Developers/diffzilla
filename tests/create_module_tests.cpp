#include "create_module.hpp"
#include "diff_image_store.hpp"
#include "diff_scoring_settings.hpp"
#include "create_module_fixture.hpp"
#include "diff_project.hpp"
#include "revision_editor.hpp"
#include "diff_ownership_range.hpp"
#include "diffzilla/reference.hpp"
#include "output_reads.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/fold.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/scan.hpp"
#include "diff_replica_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_replicated_review.hpp"
#include "diff_replicated_lifecycle.hpp"
#include "diff_replicated_policy.hpp"
#include "diff_replicated_adoption.hpp"
#include "diff_replicated_object.hpp"
#include "input_read_wait.hpp"
#include "test_case.hpp"
#include <chrono>
#include <iostream>
#include <fstream>
#include <functional>
#include <map>

namespace {
using namespace diffzilla;
using namespace create_module_testing;
namespace d=diffzilla::diff;
using Json=nlohmann::json;
using diffzilla::test::need;
std::span<d::CreateModuleSymbol> fixture_symbols(d::CreateModuleInput& input)
{
    // Failure fixtures modify private captures to exercise review validation.
    if (!input.captured_symbols) return {};
    return *std::const_pointer_cast<std::vector<d::CreateModuleSymbol>>(input.captured_symbols);
}

void need(bool value, const char* message, const Json* details)
{
    if (!value && details) std::cerr << details->dump(1).substr(0, 6000) << '\n';
    diffzilla::test::need(value, message);
}
struct Fixture {
    diffzilla::test::TempDir temp{"create-module"};
    Original original{temp.path()};
    fs::path objects=temp.path()/"objects",root=temp.path()/"project";
    PeImage image=parse_pe(original.bytes);
    std::unique_ptr<ProjectEditor> editor;
    d::ImageModeOptions options;
    Fixture() {original.function("unknown","_unk",0x1040);original.data("q","_q",0x3100,4);fs::create_directories(objects);options.rebuilt_root=objects;options.capture_create_module=true;}
    void open() {image=parse_pe(original.bytes);original.project.image.sha256=image.sha256();original.project.diff_configuration=with_diff_build_paths(original.project.diff_configuration,DiffBuildPaths{{},"../objects"});save_project_new(original.project,root);editor=std::make_unique<ProjectEditor>(load_project_snapshot(root));}
    void write(std::string name="yours.obj",std::vector<std::byte> bytes=your_object()) {
        fs::create_directories((objects/name).parent_path());testing::PdbDiffFixture::write(objects/name,bytes);
    }
    ProjectReadView view() {return ProjectReadView::retain(editor->retain_revision());}
    d::ImageModeReport compare() {return d::image_mode_report(view(),image,options);}
};
Json scores(const d::ImageModeReport& report) {
    auto doc=Json::parse(report.json);Json out=Json::object();
    for(auto row:doc.at("symbols")) {
        Json kept;
        for(const auto* key:{"state","effective_state","strict_percent","code_only_percent","effective_strict_percent","effective_code_only_percent","target_bytes","base_bytes","extent_confirmed","analysis_complete","placement_matches","target_extent_source","base_extent_source"})
            if(row.contains(key)) kept[key]=row[key];
        out[row.at("input").get<std::string>()+":"+row.at("name").get<std::string>()]=kept;
    }
    for(const auto* key:{"overview","effective_overview","settled_overview","settled_effective_overview"}) out[key]=doc.at(key);
    const auto document=Json::parse(report.json);
    for(const auto* key:{"measured","data","overview_bytes","effective_overview_bytes"}) out[std::string("summary.")+key]=document.at("summary").at(key);
    return out;
}
void equal_scores(Fixture& f,const d::ImageModeReport& before,std::string context = {},bool existing_problems=false,std::size_t unbound_fields=0) {
    f.options.retained=before.inputs;f.options.changed_only=true;
    const auto after=f.compare();
    const auto old=scores(before),now=scores(after);
    if(old!=now) {
        std::ifstream file(fs::path(__FILE__).parent_path()/"create_module_oracle.json",std::ios::binary);
        Json expected;file>>expected;
        if(!expected.contains(context) || expected.at(context).at("before")!=old || expected.at(context).at("after")!=now) {
            std::cerr<<"ORACLE "<<context<<"\nBEFORE "<<old.dump(1)<<"\nAFTER "<<now.dump(1)<<'\n';
            need(false,"Create module made an unreviewed score, state, size or coverage change");
        }
        for(const auto& [key,row]:old.items()) if(row.is_object() && row.contains("state")) {
            need(now.contains(key),"Create module removed an object's row");
            for(const auto* score:{"strict_percent","code_only_percent","effective_strict_percent","effective_code_only_percent"})
                if(row.contains(score) && row.at(score).is_number())
                    need(now.at(key).contains(score) && now.at(key).at(score).is_number() && now.at(key).at(score).get<double>()>=row.at(score).get<double>(),"Create module made a symbol's score worse");
            if(row.at("state")=="ambiguous" || row.at("state")=="several-objects")need(now.at(key).at("state")!="unpaired","Create module lost pairing information");
            if(row.value("extent_confirmed",false)) need(now.at(key).value("extent_confirmed",false),"Create module lost a confirmed extent");
            if(row.value("analysis_complete",false)) need(now.at(key).value("analysis_complete",false),"Create module lost complete analysis");
        }
    }
    const auto diagnostics=check_project(f.editor->draft(),{},&f.image);
    for(const auto& e:diagnostics) std::cerr<<e.code<<": "<<e.entity_id<<" "<<e.message<<'\n';
    if(unbound_fields) {
        need(diagnostics.size()==unbound_fields && std::ranges::all_of(diagnostics,[](const auto& diagnostic){return diagnostic.code=="relocation-without-target";}),"Unbound fields must report only the expected missing-target warnings");
    } else if(existing_problems) {
        const auto original=before.inputs.create_module_capture()->source.materialize();
        const auto previous=check_project(original,{},&f.image);
        const auto values=[](const auto& rows){Json out=Json::array();for(const auto& row:rows)out.push_back({row.code,row.entity_id,row.module_id,row.message,static_cast<int>(row.severity)});return out;};
        need(values(diagnostics)==values(previous),"Create module changed existing Check findings");
    } else need(diagnostics.empty(),"The created module does not pass check");
}
std::map<fs::path,std::size_t> observed_reads;
struct Observe {
    Observe(){observed_reads.clear();detail::set_output_read_observer([](auto,const auto& path){++observed_reads[path];});}
    ~Observe(){detail::set_output_read_observer(nullptr);}
};
void oracle() {
    Fixture f;f.write();f.open();
    Observe observe;auto& reads=observed_reads;
    const auto before=d::collect_create_module(f.view(),f.image,f.options);
    need(reads.size()==1 && reads.begin()->second==1,"Collect must read each object once");reads.clear();
    need(!fs::exists(f.root/".local"/"create-module"),"Preview wrote an unused results store");
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("symbols")==5,"The preview must include the three functions and two data symbols");
    need(f.editor->draft().modules.empty(),"Preview wrote the mapping");
    need(d::apply_create_module(*f.editor,f.image,plan),"Create module did not write the mapping");
    need(reads.empty(),"Apply read a compiler output");
    equal_scores(f,before,"oracle");
    need(reads.empty(),"The mapping-only refresh reread objects");
    detail::set_output_read_observer(nullptr);
    need(f.editor->undo_labels().size()==1,"One object must be one undo step");
    need(f.editor->undo() && f.editor->draft().modules.empty(),"Undo did not restore no-module mapping");
    need(f.editor->redo() && f.editor->draft().modules.size()==1,"Redo did not restore the module");
    need(f.editor->draft().required_features.at("create-module")==1,"Create module needs a required feature guard");
    auto changes=f.editor->prepare_save("Create modules");commit_project_changes(f.editor->base(),changes);
    const auto loaded=load_project_snapshot(f.root);
    need(loaded.project().required_features.at("create-module")==1,"The feature was lost on save");
}
void stale_and_moved() {
    Fixture f;f.write();f.open();const auto before=f.compare();
    fs::rename(f.objects/"yours.obj",f.objects/"moved.obj");
    const auto moved=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto reason=moved.preview().at("objects").at(0).at("left_alone").at(0).at("message").get<std::string>();
    need(reason.find("yours.obj")!=reason.npos && reason.find("_f")!=reason.npos && reason.find("Compare")!=reason.npos,"A moved object must name the object, symbol and next step");
    need(moved.preview().at("counts").at("modules")==0,"A moved object was not left alone");
    bool refused=false;
    fs::rename(f.objects/"moved.obj",f.objects/"yours.obj");const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    f.editor->apply("Rename",[](Project& p){p.symbols.front().name="_new";});
    refused=false;try{d::apply_create_module(*f.editor,f.image,plan);}catch(const ValidationError&){refused=true;}
    need(refused && f.editor->draft().modules.empty(),"A stale plan must leave the mapping alone");
}
// A variable placed past the original .data's stored bytes (SizeOfRawData) is zero-filled at load: the allocation the
// object creates there is BSS, even though the object puts it in .data.
void storage_past_stored_bytes_is_bss() {
    Fixture f;f.original.data("late","_late",0x3400,4);
    // .data: 0x200 stored bytes, loaded as 0x800.
    testing::put32(f.original.bytes,testing::SyntheticPe::section_table+2*40+8,0x800);
    for(auto& s:f.original.project.sections) if(s.start.value==0x3000) s.end=0x3800;
    f.write("late.obj",coff({{".data",body({0,0,0,0}),data_flags,{}}},{{"_late",0,1,external}}));f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(d::apply_create_module(*f.editor,f.image,plan),"Create module did not write the mapping");
    const auto& p=f.editor->draft();
    const auto& symbol=*std::ranges::find(p.symbols,"late",&ProjectSymbol::id);
    const auto owner=std::ranges::find(p.contributions,symbol.contribution_id,&Contribution::id);
    need(owner!=p.contributions.end() && owner->kind==SectionKind::Bss,"An allocation past SizeOfRawData was not BSS");
    for(const auto& e:check_project(p,{},&f.image))
        need(e.code!="unbacked-initialized-data" && e.code!="nonzero-bss-backing","The created allocation fails check");
}
std::vector<std::byte> renamed_object() {
    auto bytes=your_object(false);
    for(std::size_t n=0;n+3<bytes.size();++n) {
        if(bytes[n]==std::byte{'_'} && bytes[n+1]==std::byte{'f'} && bytes[n+2]==std::byte{0}) bytes[n+1]=std::byte{'z'};
        if(bytes[n]==std::byte{'_'} && bytes[n+1]==std::byte{'t'} && bytes[n+2]==std::byte{0}) bytes[n+1]=std::byte{'u'};
    }
    return bytes;
}
void reviewed_renames() {
    Fixture f;f.write("yours.obj",renamed_object());
    f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:yours.obj","f","_z");
    f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:yours.obj","t","_u");
    DiffMask mask;mask.id="mask";mask.image_sha256=f.image.sha256();mask.unit="object:yours.obj";mask.symbol="t";mask.size=1;mask.note="Synthetic mask";
    f.original.project.diff_configuration=with_diff_mask(f.original.project.diff_configuration,mask);
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"reviewed_renames");
    const auto& p=f.editor->draft();
    for(const auto* symbol:{"f","t"}) need(!std::ranges::find(p.symbols,symbol,&ProjectSymbol::id)->contribution_id.empty(),"Reviewed renamed pair was left out");
    need(p.diff_configuration.pairs().size()==4 && p.diff_configuration.masks().size()==2,"Reviewed pairs and masks must be preserved for the new module");
}
void score_regression_is_opt_in_and_masks_do_not_choose()
{
    Fixture f;
    Bytes data;
    for (unsigned n = 0; n < 4; ++n) data.u(0, 4);
    for (unsigned n = 0; n < 8; ++n) data.u(n + 1, 4);
    f.write("values.obj", coff({{".data", data, data_flags, {}}},
                               {{"_gArr", 0, 1, external}, {"_t", 16, 1, external}}));
    f.open();
    const auto before = f.compare();
    // Set each of two different recorded scores in turn. The object and the
    // engine's trial scores stay the same for both reviews.
    auto kept = std::const_pointer_cast<d::CreateModuleCapture>(before.inputs.create_module_capture());
    const auto original = fixture_symbols(kept->objects.at(0));
    auto row = std::ranges::find(original, std::string("gArr"), &d::CreateModuleSymbol::symbol);
    need(row != original.end() && row->score.percentages[0] && *row->score.percentages[0] < 100,
         "The retained data fixture must have a measurable difference");
    const auto reviewed_row = [](const d::CreateModulePlan& plan) {
        for (const auto& item : plan.preview().at("objects").at(0).at("review_rows"))
            if (item.at("symbol") == "gArr") return item;
        throw std::runtime_error("The preview did not include the original data identity");
    };
    const auto effective = row->score.percentages[2];
    row->score.percentages[2] = 100;
    const auto masked = d::plan_create_module(f.view(), f.image, before.inputs);
    need(reviewed_row(masked).at("ticked") == true, "Reporting masks chose what to add to the mapping");

    row->score.percentages[2] = effective;
    row->score.percentages[0] = 100;
    const std::array<StableId, 1> edited_selection{"gArr"};
    try {
        d::apply_create_module(*f.editor, f.image,
            d::select_create_module_symbols(f.view(), f.image, masked, edited_selection));
        need(false, "An edited selection with a newly lower row was applied");
    } catch (const ValidationError& error) {
        const std::string_view message = error.what();
        need(message.find("values.obj: _gArr.") != message.npos &&
             message.find("Change the selection and open a new preview.") != message.npos,
             "The score guard did not explain the refused row");
    }
    need(f.editor->draft().modules.empty() && !f.editor->can_undo(), "A refused score drop changed the mapping");
    const auto preview = d::plan_create_module(f.view(), f.image, before.inputs);
    const auto choice = reviewed_row(preview);
    need(choice.at("selectable") == true && choice.at("ticked") == false, "The lower score must start unticked");
    need(choice.at("before") == 100.0 && choice.at("included_after").get<double>() < 100.0 &&
         choice.at("reason").get<std::string>().find("lower") != std::string::npos,
         "The unticked row must explain the lower score");
    need(preview.preview().at("counts").at("symbols") == 1, "The other data must still be ticked");
    need(d::apply_create_module(*f.editor, f.image, preview), "The default review did not add the other data");
    const auto unassigned = std::ranges::find(f.editor->draft().symbols, std::string("gArr"), &ProjectSymbol::id);
    need(unassigned != f.editor->draft().symbols.end() && unassigned->contribution_id.empty() &&
         f.editor->draft().contributions.size() == 1, "A default apply changed the unticked symbol");
    need(f.editor->undo(), "Undo did not restore the mapping before the review");
    NativeTaskControl control;
    bool scored_empty = false;
    control.progress = [&](const NativeTaskProgress& progress) {
        scored_empty |= progress.phase == "create-module-score-start";
    };
    const auto empty = d::select_create_module_symbols(f.view(), f.image, preview, std::span<const StableId>{}, &control);
    need(!scored_empty && empty.preview().at("counts").at("symbols") == 0,
         "A selection with no ticks ran a score trial");
    const std::array<StableId, 2> selected{"gArr", "t"};
    const auto confirmed = d::select_create_module_symbols(f.view(), f.image, preview, selected);
    need(reviewed_row(confirmed).at("ticked") == true, "The user could not tick the lower match");
    need(d::apply_create_module(*f.editor, f.image, confirmed), "The reviewed symbols were not applied");
    need(f.editor->draft().contributions.size() == 2 && f.editor->undo_labels().size() == 1,
         "The two reviewed symbols must be applied together");
}
void renamed_data_uses_its_original_symbol()
{
    Fixture f;
    f.original.project.modules.push_back({"existing", "Existing", "yours.obj"});
    f.original.project.diff_configuration = with_diff_pair(f.original.project.diff_configuration, "existing", "t", "_u");
    f.write("yours.obj", renamed_object());
    f.open();
    const auto before = f.compare();
    Observe observe;
    const std::array<std::string, 1> objects{"yours.obj"};
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs, objects, nullptr, "t");
    const auto& row = plan.preview().at("objects").at(0).at("review_rows").at(0);
    need(row.at("object_name") == "_u" && row.at("mapping_name") == "_t" && row.at("ticked") == true,
         "The review lost either name of the existing original data");
    const std::array<StableId, 1> ticked{"t"};
    const auto selected = d::select_create_module_symbols(f.view(), f.image, plan, ticked);
    const auto symbol_count = f.editor->draft().symbols.size();
    need(d::apply_create_module(*f.editor, f.image, selected), "The reviewed data was not added");
    const auto& p = f.editor->draft();
    const auto data = std::ranges::find(p.symbols, "t", &ProjectSymbol::id);
    need(p.symbols.size() == symbol_count && data->name == "_t" && !data->contribution_id.empty(),
         "Adding renamed data lost or duplicated its original symbol");
    need(observed_reads.empty() && f.editor->undo_labels().size() == 1, "The edit read an output or split the undo step");
}

void scores_follow_the_selected_relocation_target()
{
    Fixture f;
    auto bytes = your_object(false);
    const auto original_data = body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0});
    const auto payload = std::ranges::search(bytes, original_data);
    need(!payload.empty(), "The reference target is missing from the object fixture");
    *payload.begin() = std::byte{0xff};
    f.write("dependency.obj", std::move(bytes));
    f.open();
    const auto before = f.compare();
    auto capture = std::const_pointer_cast<d::CreateModuleCapture>(before.inputs.create_module_capture());
    const auto retained = fixture_symbols(capture->objects.at(0));
    const auto target = std::ranges::find(retained, StableId("gArr"), &d::CreateModuleSymbol::symbol);
    const auto caller = std::ranges::find(retained, StableId("f"), &d::CreateModuleSymbol::symbol);
    need(target != retained.end() && caller != retained.end() &&
         std::ranges::any_of(caller->fields, [](const auto& field) { return field.native_target == "gArr"; }),
         "The caller did not retain its reference to the data row");
    target->score.percentages[0] = 100;
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs);
    const auto& rows = plan.preview().at("objects").at(0).at("review_rows");
    const auto row = [&](std::string_view id) -> const Json& {
        const auto at = std::ranges::find_if(rows, [&](const Json& entry) {
            return entry.at("symbol").get_ref<const std::string&>() == id;
        });
        need(at != rows.end(), "A dependency row was missing from the review");
        return *at;
    };
    need(row("gArr").at("ticked") == false && row("f").at("ticked") == true,
         "The score of the relocated caller did not justify selecting it without its data target");
    d::apply_create_module(*f.editor, f.image, plan);
    const auto actual = scores(f.compare());
    need(row("f").at("after") == actual.at("dependency.obj:_f").at("strict_percent") &&
         row("gArr").at("after") == actual.at("dependency.obj:_gArr").at("strict_percent"),
         "The after scores do not describe the applied selection");
}
void renamed_module_reserves_the_suggested_name()
{
    Fixture f;
    f.original.project.modules.push_back({"existing", "Old name", "older.obj"});
    f.write();
    f.open();
    f.editor->apply("Rename module", [](Project& project) { project.modules.front().name = "yours"; });
    const auto before = f.compare();
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs);
    need(plan.preview().at("objects").at(0).at("module").at("name") == "yours (2)",
         "The preview did not suffix the name after the mapper rename");
}
void renamed_object_is_never_created_from_its_old_capture()
{
    Fixture f;
    f.write();
    f.open();
    const auto kept = f.compare();
    fs::rename(f.objects / "yours.obj", f.objects / "renamed.obj");
    {
        Observe observe;
        const std::array<std::string, 1> old_path{"yours.obj"};
        const auto plan = d::plan_create_module(f.view(), f.image, kept.inputs, old_path);
        const auto& object = plan.preview().at("objects").at(0);
        need(object.at("symbols").empty() && object.at("left_alone").at(0).at("message").get<std::string>().find("Compare") != std::string::npos,
             "The preview used old results after the object was renamed");
        need(!d::apply_create_module(*f.editor, f.image, plan) && observed_reads.empty(), "The stale review read or edited the mapping");
    }
    const std::array<std::string, 1> new_path{"renamed.obj"};
    const auto refreshed = f.compare();
    const auto current = d::plan_create_module(f.view(), f.image, refreshed.inputs, new_path);
    need(current.preview().at("objects").at(0).at("module").at("object_path") == "renamed.obj",
         "The new comparison still used the old object path");
}
void path_key_override_keeps_existing_module() {
    Fixture f;f.original.project.modules.push_back({"other","Unrelated","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});
    f.original.symbol("dup-1").contribution_id="owned";
    f.original.project.modules.push_back({"existing","Kept name","older.obj"});
    f.original.project.diff_configuration=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.older]\npath='yours.obj'\n"}});
    f.write();f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("modules")==0,"Create module ignored a path-key override");
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"module_paths_and_owners");
    need(f.editor->draft().modules.size()==2 && std::ranges::find(f.editor->draft().modules,"existing",&Module::id)!=f.editor->draft().modules.end(),"Path override created another module");
}
void module_paths_and_owners() {
    Fixture f;f.original.project.modules.push_back({"other","unrelated","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});
    f.original.symbol("dup-1").contribution_id="owned";
    f.original.project.modules.push_back({"existing","Kept name","older.obj"});
    f.original.project.diff_configuration=with_diff_build_paths(f.original.project.diff_configuration,DiffBuildPaths{{},{},"existing","yours.obj"});
    f.write();f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("modules")==0,"Existing module must match by object path");
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"module_paths_and_owners");
    need(std::ranges::find(f.editor->draft().modules,"existing",&Module::id)->name=="Kept name","Create module changed an existing module name");
    need(std::ranges::find(f.editor->draft().symbols,"dup-1",&ProjectSymbol::id)->contribution_id=="owned","Create module stole a static symbol");
}
void same_base_name() {
    Fixture f;f.write("a/same.obj",your_object(false));
    auto one=body({0x77,0,0,0});auto object=coff({{".data",one,data_flags,{}}},{{"_after",0,1,external}});
    f.write("b/same.obj",object);f.original.project.modules.push_back({"old","a/same","old.obj"});f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"same_base_name");
    need(plan.preview().dump().find("a/same (2)")!=std::string::npos,"A clashing name needs a unique numbered suffix in the preview");
    std::set<std::string> names;for(const auto& module:f.editor->draft().modules)names.insert(module.name);
    need(names.size()==f.editor->draft().modules.size(),"Created module names are not unique");
    const auto a=std::ranges::find(f.editor->draft().modules,"a/same.obj",&Module::object_path);
    need(a!=f.editor->draft().modules.end() && a->name=="a/same (2)","The stored module name differs from the preview's numbered suffix");
    need(f.editor->draft().modules.size()==3,"Two paths with the same base name must create two modules");
    need(f.editor->undo_labels().size()==1,"All objects must be one undo step");
    need(f.editor->undo() && f.editor->draft().modules.size()==1,"Bulk undo did not restore the mapping");
}

void data_evidence() {
    Fixture f;f.original.put_word(0x3080, f.original.base()+0x3008);f.image=parse_pe(f.original.bytes);
    f.original.data("pointer","_pointer",0x3080,4);
    Bytes data;for(unsigned n=0;n<4;++n) data.u(0x10*(n+1),4);data.u(8,4);
    f.write("pointer.obj",coff({{".data",data,data_flags,{{16,0,dir32}}}},{{"_gArr",0,1,external},{"_pointer",16,1,external}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("relocations")==1,"The data evidence field was not previewed");
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"data_evidence");
    const auto& field=f.editor->draft().references.front();
    need(field.source==Rva{0x3080} && field.target_id=="gArr" && field.addend==8,"The data field lost its original target or addend");
}
// A table of four pointers: one agrees, one points elsewhere in the original, one has no symbol in the mapping, and
// the original's last word is not an address.
void data_field_evidence_is_shared() {
    Fixture f;const auto base=f.original.base();
    f.original.put_word(0x3080,base+0x1010);f.original.put_word(0x3084,base+0x1020);
    f.original.put_word(0x3088,base+0x1010);f.original.put_word(0x308c,7);
    f.original.data("tbl","_tbl",0x3080,16);
    f.write("tbl.obj",coff({{".data",body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}),data_flags,{{0,1,dir32},{4,1,dir32},{8,2,dir32},{12,1,dir32}}}},
        {{"_tbl",0,1,external},{"_g",0,0,external},{"_nowhere",0,0,external}}));
    f.open();const auto report=f.compare();
    const auto capture=report.inputs.create_module_capture();
    need(capture!=nullptr,"Create module captured nothing");
    const d::CreateModuleSymbol* table=nullptr;
    for(const auto& object:capture->objects) for(const auto& symbol:object.symbols()) if(symbol.symbol=="tbl") table=&symbol;
    need(table!=nullptr,"The table was not captured");
    Json fields=Json::array();
    for(const auto& r:table->fields)
        fields.push_back({{"offset",r.offset},{"observed",r.state==d::ReferenceState::Observed},{"name",r.target_name},{"addend",r.addend},
            {"address",r.target_address?Json(*r.target_address):Json()},{"target",r.native_target},{"no_name",r.no_name},
            {"observed_address",r.observed_address?Json(*r.observed_address):Json()},
            {"absolute",r.target_absolute_value?Json(*r.target_absolute_value):Json()}});
    // Written by the comparison before the check moved into data_field_evidence.
    const auto pinned=Json::parse(R"([{"absolute":null,"addend":0,"address":4198416,"name":"_g","no_name":false,"observed":false,"observed_address":null,"offset":0,"target":"g"},{"absolute":null,"addend":0,"address":4198432,"name":"_h","no_name":false,"observed":true,"observed_address":null,"offset":4,"target":"h"},{"absolute":null,"addend":0,"address":4198416,"name":"_g","no_name":false,"observed":true,"observed_address":null,"offset":8,"target":"g"},{"absolute":null,"addend":0,"address":null,"name":"","no_name":true,"observed":true,"observed_address":null,"offset":12,"target":""}])");
    need(fields==pinned,"The comparison of data no module owns changed its fields");
    need(table->data_fields.size()==table->fields.size(),"The captured data fields differ from the comparison's");
    for(std::size_t n=0;n<table->fields.size();++n) {
        const auto& field=table->fields[n];const auto& evidence=table->data_fields[n];
        need(evidence.offset==field.offset && evidence.agrees==(field.state!=d::ReferenceState::Observed),"A captured data field disagrees with the comparison");
        if(evidence.agrees) need(evidence.your_target==field.target_name && evidence.your_addend==field.addend && evidence.your_target_id==field.native_target,"An agreeing field lost your target");
        else need(evidence.original_is_address==(field.no_name ? field.observed_address.has_value() : !field.target_name.empty())
            && evidence.original_target==field.target_name && evidence.original_target_id==field.native_target,"A field that does not agree lost the original's reading");
    }
    need(!table->data_fields[2].agrees && table->data_fields[2].your_target=="_nowhere" && !table->data_fields[2].your_target_address,"The unresolved field must still show your name");
    need(!table->data_fields[3].original_is_address && table->data_fields[3].original_value==7,"The word 7 is not an address in the original");
}
// Two tables of two pointers. The original's words: 0x3080 _f, 0x3084 _g, 0x3090 _f, 0x3094 _h. Your object's
// tables.obj points them at _f, _g, _f and _g, so _tableB+4 does not agree with the original.
void two_tables(Fixture& f) {
    const auto base=f.original.base();
    f.original.put_word(0x3080,base+0x1000);f.original.put_word(0x3084,base+0x1010);
    f.original.put_word(0x3090,base+0x1000);f.original.put_word(0x3094,base+0x1020);
    f.original.data("ta","_tableA",0x3080,8);f.original.data("tb","_tableB",0x3090,8);
}
// Symbols 0 _tableA and 1 _tableB, then the targets; relocations name symbols by index.
std::vector<std::byte> tables_object(std::vector<RawSymbol> targets={{"_f",0,0,external},{"_g",0,0,external}},
    std::vector<std::array<std::uint32_t,3>> fields={{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}},Bytes data=body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0})) {
    std::vector<RawSymbol> symbols{{"_tableA",0,1,external},{"_tableB",8,1,external}};
    symbols.insert(symbols.end(),targets.begin(),targets.end());
    return coff({{".data",std::move(data),data_flags,std::move(fields)}},symbols);
}
// The last symbol gets a section auxiliary record, so a static named like its section is a section symbol.
std::vector<std::byte> with_section_record(std::vector<std::byte> bytes,std::uint32_t length) {
    const auto get=[&](std::size_t at){std::uint32_t v=0;for(unsigned n=0;n<4;++n)v|=std::to_integer<std::uint32_t>(bytes.at(at+n))<<(8*n);return v;};
    const auto symbols=get(8),count=get(12);
    bytes.at(symbols+18*(count-1)+17)=std::byte{1};
    std::vector<std::byte> aux(18);for(unsigned n=0;n<4;++n)aux[n]=std::byte((length>>(8*n))&255);
    bytes.insert(bytes.begin()+symbols+18*count,aux.begin(),aux.end());
    for(unsigned n=0;n<4;++n)bytes.at(12+n)=std::byte(((count+1)>>(8*n))&255);
    return bytes;
}
Json review_row(const d::CreateModulePlan& plan,std::string_view symbol) {
    for(const auto& object:plan.preview().at("objects")) for(const auto& row:object.at("review_rows")) if(row.at("symbol").get<std::string>()==symbol) return row;
    need(false,"The preview has no review row for the symbol",&plan.preview());return {};
}
Json only_number(const Json& row) {
    need(row.contains("left_as_numbers") && row.at("left_as_numbers").size()==1,"The row must list exactly one pointer left as a number",&row);
    return row.at("left_as_numbers").front();
}
std::shared_ptr<d::CreateModuleCapture> edit_capture(const d::ImageModeReport& report) {
    return std::const_pointer_cast<d::CreateModuleCapture>(report.inputs.create_module_capture());
}
d::CreateModuleSymbol& captured(d::CreateModuleCapture& capture,std::string_view symbol) {
    for(auto& object:capture.objects) for(auto& row:fixture_symbols(object)) if(row.symbol==symbol) return row;
    throw std::runtime_error("The capture has no such symbol");
}
bool has_reference_at(const Project& p,std::uint32_t rva) {
    return std::ranges::any_of(p.references,[&](const auto& r){return r.source.value==rva;});
}
std::string refusal(const std::function<void()>& action) {
    try{action();}catch(const ValidationError& e){return e.what();}
    return {};
}
void two_tables_one_odd_pointer() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();
    Observe observe;auto& reads=observed_reads;
    const auto before=d::collect_create_module(f.view(),f.image,f.options);reads.clear();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta"),b=review_row(plan,"tb");
    need(a.at("ticked")==true && b.at("ticked")==true,"Both tables must be offered and ticked",&plan.preview());
    need(!a.contains("left_as_numbers") && !a.contains("note"),"_tableA has no pointer left as a number",&a);
    need(b.at("note")=="1 pointer in _tableB is left as a number. You can store it later with Make relocation in the mapper's Possible pointers panel.","The note on _tableB is wrong",&b);
    const auto left=only_number(b);
    need(left.at("offset")==4 && left.at("source")==0x3094 && left.at("original_target")=="_h" && left.at("your_target")=="_g" && left.at("code")=="disagrees"
        && left.at("reason")=="The pointer at +4 points to _h in the original and to _g in your object, so it is left as a number.","The pointer left as a number is wrong",&left);
    const auto& counts=plan.preview().at("counts");
    need(counts.at("relocations")==3 && counts.at("left_as_numbers")==1 && counts.at("symbols")==2,"The counts are wrong",&counts);
    std::size_t rows=0;
    for(const auto& change:plan.preview().at("changes")) {
        if(change.at("kind")=="left-as-number") {++rows;need(change.at("symbol")=="tb" && change.at("code")=="disagrees","The change row of the pointer is wrong",&change);}
        if(change.at("kind")=="review-symbol" && change.at("symbol")=="tb")
            need(!change.contains("left_as_numbers") && change.at("left_as_numbers_count")==1,"A review change row must count its pointers, not list them",&change);
    }
    need(rows==1,"One change row per pointer left as a number");
    need(d::apply_create_module(*f.editor,f.image,plan),"Create module did not write the mapping");
    need(f.editor->draft().references.size()==3 && !has_reference_at(f.editor->draft(),0x3094),"Apply stored the pointer left as a number");
    equal_scores(f,before,"two_tables_one_odd_pointer");
    need(reads.empty(),"Plan or apply read a compiler output");
    need(f.editor->undo_labels().size()==1,"One object must be one undo step");
    need(f.editor->undo() && f.editor->draft().modules.empty() && f.editor->draft().references.empty(),"Undo did not restore the mapping");
    need(f.editor->redo() && f.editor->draft().references.size()==3,"Redo did not repeat Create module");
}
void odd_pointer_strict_score_never_rises() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    need(d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs)),"Create module did not write the mapping");
    f.options.retained=before.inputs;f.options.changed_only=true;
    const auto old=scores(before).at("tables.obj:_tableB"),now=scores(f.compare()).at("tables.obj:_tableB");
    need(old.at("strict_percent")==now.at("strict_percent") && old.at("code_only_percent")==now.at("code_only_percent"),"A pointer left as a number changed the match",&now);
    need(now.at("strict_percent").get<double>()<100,"The pointer left as a number must stay a difference",&now);
}
void created_module_warns_in_export_until_made() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    need(d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs)),"Create module did not write the mapping");
    const auto exported=[&](const std::string& name) {
        auto changes=f.editor->prepare_save(name);commit_project_changes(f.editor->base(),changes);
        f.editor=std::make_unique<ProjectEditor>(load_project_snapshot(f.root));
        const auto summary=export_module(load_project_snapshot(f.root),f.image,"tables",f.temp.path()/name);
        need(summary.exported==1,"The created module did not export");
        std::vector<std::string> pointers,raw;
        for(const auto& diagnostic:summary.units.at(0).diagnostics) {
            if(diagnostic.code=="possible-pointers-without-relocation") pointers.push_back(diagnostic.message);
            if(diagnostic.code=="data-without-relocation-evidence") raw.push_back(diagnostic.message);
        }
        need(raw.empty(),"A table with stored pointers was reported as having no relocation");
        return pointers;
    };
    need(exported("created")==std::vector<std::string>{"1 possible pointer in _tableB exports as a number. Review it in the mapper's Possible pointers panel."},
        "The pointer left as a number does not warn in Export");
    const auto& draft=f.editor->draft();
    const auto owner=std::ranges::find_if(draft.contributions,[](const auto& c){return c.rva.value<=0x3094 && 0x3094<c.rva.value+c.size;});
    need(owner!=draft.contributions.end(),"No allocation owns _tableB");
    const auto contribution=owner->id;
    f.editor->apply("Make relocation",[&](Project& p){
        p.references.push_back({"made",contribution,Rva{0x3094},RelocationKind::Dir32,"h",0,Rva{0x1020},diffzilla::ReferenceState::Accepted});
    });
    need(exported("made").empty(),"Making the relocation did not clear the warning");
}
// _tableB+4 is _g+4 in your object and _g+8 in the original. With addends left out of the match, the comparison
// excuses the field while it names _g on both sides; left as a number, it is a difference, so the match drops.
void excusing_mapping_drop_starts_unticked() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x1018);f.original.symbol("g").size=16;
    DiffPreferences preferences;preferences.addend=false;
    f.original.project.diff_configuration=with_diff_preferences(f.original.project.diff_configuration,preferences);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}},body({0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0})));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto b=review_row(plan,"tb");
    need(b.at("ticked")==false && b.at("score_drops")==true && b.at("selectable")==true && b.at("reason")=="This symbol's match would be lower.","The lower match of _tableB must start unticked",&b);
    need(only_number(b).at("code")=="disagrees" && only_number(b).at("reason")=="The pointer at +4 points to _g+8 in the original and to _g+4 in your object, so it is left as a number.",
        "The pointer must be left as a number",&b);
    need(review_row(plan,"ta").at("ticked")==true,"_tableA must stay ticked",&plan.preview());
    const std::vector<StableId> alone{"tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,alone)),"Ticking the lower row alone did not apply");
    need(has_reference_at(f.editor->draft(),0x3090) && !has_reference_at(f.editor->draft(),0x3094) && !has_reference_at(f.editor->draft(),0x3080),
        "Apply did not add _tableB alone with its pointer left as a number");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The created module does not pass Check");
}
void pointer_not_an_address_is_a_number() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,7);f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto b=review_row(plan,"tb");
    need(only_number(b).at("code")=="not-an-address" && only_number(b).at("reason")=="The original's bytes at +4, 0x00000007, are not an address in the original, so the pointer is left as a number."
        && b.at("note")=="1 pointer in _tableB is left as a number.","A value that is not an address was reported wrongly",&b);
    need(d::apply_create_module(*f.editor,f.image,plan) && f.editor->draft().references.size()==3,"Apply did not store the three agreeing pointers");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The created module does not pass Check");
}
void numbered_target_is_a_number() {
    Fixture f;two_tables(f);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"$SG1",16,1,static_symbol}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}},
        body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x61,0x62,0,0})));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto b=review_row(plan,"tb");const auto left=only_number(b);
    need(left.at("code")=="numbered" && left.at("reason")=="The pointer at +4 points to $SG1, a numbered name, so it is left as a number.","A numbered target was reported wrongly",&b);
    need(b.at("note").get<std::string>().find("Possible pointers panel")!=std::string::npos,"The note must point to the Possible pointers panel",&b);
}
void pointer_into_your_own_section_is_a_number() {
    Fixture f;two_tables(f);
    f.write("tables.obj",with_section_record(tables_object({{"_f",0,0,external},{"_g",0,0,external},{".data",0,1,static_symbol}},
        {{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}),16));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto left=only_number(review_row(plan,"tb"));
    need(left.at("code")=="own-section" && left.at("reason")=="The pointer at +4 points into your object's .data section, not to a symbol, so it is left as a number.","A section target was reported wrongly",&left);
}
void target_without_a_mapping_symbol_is_a_number() {
    Fixture f;two_tables(f);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_nowhere",0,0,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto left=only_number(review_row(plan,"tb"));
    need(left.at("code")=="no-symbol" && left.at("original_target")=="_h" && left.at("your_target")=="_nowhere"
        && left.at("reason")=="The pointer at +4 points to _nowhere in your object, and the mapping has no symbol called _nowhere, so it is left as a number.","A target with no symbol was reported wrongly",&left);
}
// The original's _tableB+4 points into an allocation of module other that has no symbol there: the reason shows the
// address, never the allocation's anchor spelling.
void original_place_without_a_name_shows_its_address() {
    Fixture f;two_tables(f);
    f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"blob","other",f.original.project.sections.back().id,Rva{0x30a0},16,SectionKind::Data,1});
    f.original.put_word(0x3094,f.original.base()+0x30a4);
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto b=review_row(plan,"tb");const auto left=only_number(b);
    need(left.at("code")=="disagrees" && left.at("original_target")=="(no name)" && left.at("original_addend")==0
        && left.at("reason")=="The pointer at +4 points to 0x004030a4 (no name) in the original and to _g in your object, so it is left as a number.",
        "A place with no name was reported wrongly",&left);
    need(plan.preview().dump().find("__diffzilla_anchor_")==std::string::npos,"The preview shows an anchor spelling",&b);
}
// The mapping has a symbol called .data where your object's section-relative pointer lands, so the field agrees by
// name. A section of your object is still never stored as a relocation.
void section_target_that_agrees_is_a_number() {
    Fixture f;two_tables(f);f.original.data("sect",".data",0x30c0,4);f.original.put_word(0x3094,f.original.base()+0x30c0);
    f.write("tables.obj",with_section_record(tables_object({{"_f",0,0,external},{"_g",0,0,external},{".data",0,1,static_symbol}},
        {{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}),16));
    f.open();const auto before=f.compare();
    const auto& fields=captured(*edit_capture(before),"tb").data_fields;
    const auto field=std::ranges::find(fields,4u,&diffzilla::detail::DataFieldEvidence::offset);
    need(field!=fields.end() && field->agrees && field->own_section,"The fixture's section field does not agree with the original");
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto left=only_number(review_row(plan,"tb"));
    need(left.at("code")=="own-section" && left.at("reason")=="The pointer at +4 points into your object's .data section, not to a symbol, so it is left as a number.",
        "A section field that agrees was stored",&left);
    const std::vector<StableId> ticks{"ta","tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
    need(!has_reference_at(f.editor->draft(),0x3094) && check_project(f.editor->draft(),{},&f.image).empty(),"A section field was stored");
}
// An object that changed after the preview is left alone: its rows keep no pointer left as a number.
void changed_object_rows_have_no_numbers() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(review_row(plan,"tb").contains("left_as_numbers"),"The fixture has no pointer left as a number");
    fs::last_write_time(f.objects/"tables.obj",fs::last_write_time(f.objects/"tables.obj")+std::chrono::seconds(2));
    const auto current=d::current_create_module_plan(f.view(),f.image,plan);
    const auto row=review_row(current,"tb");
    need(row.at("selectable")==false && !row.contains("note") && !row.contains("left_as_numbers")
        && !current.preview().at("counts").contains("left_as_numbers"),"A changed object kept its pointers left as numbers",&row);
}
void struck_out_place_stays_struck_out() {
    Fixture f;two_tables(f);
    f.original.project.references.push_back({"struck",{},Rva{0x3084},RelocationKind::Dir32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Rejected});
    f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta");const auto left=only_number(a);
    need(left.at("code")=="struck-out" && left.at("reason")=="You struck out the relocation at +4, so the pointer is left as a number.","The struck-out place was reported wrongly",&left);
    need(a.at("note")=="1 pointer in _tableA is left as a number. You struck out the relocation there. Restore relocation in the mapper's Possible pointers panel stores it again.",
        "The note on a struck-out place must point to Restore relocation",&a);
    const std::vector<StableId> ticks{"ta","tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
    const auto row=std::ranges::find(f.editor->draft().references,"struck",&ProjectReference::id);
    need(row!=f.editor->draft().references.end(),"The struck-out record was lost");
    need(!row->contribution_id.empty() && row->state==diffzilla::ReferenceState::Rejected,"The struck-out record was not attached, or was restored");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The created module does not pass Check");
}
void pointer_to_another_modules_static_is_a_number() {
    const auto counted=[](Fixture& f) {
        two_tables(f);
        f.original.project.modules.push_back({"other","Other","other.obj"});
        f.original.project.contributions.push_back({"counter","other",f.original.project.sections.back().id,Rva{0x30a0},4,SectionKind::Data,1});
        f.original.data("count","_count",0x30a0,4,SymbolBinding::Local);f.original.symbol("count").contribution_id="counter";
        f.original.put_word(0x3080,f.original.base()+0x30a0);
        f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_count",0,0,external}},{{0,4,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}}));
    };
    {
        // With a second pointer that does not agree, the note says which one Make relocation can store.
        Fixture f;counted(f);f.original.put_word(0x3084,f.original.base()+0x1020);f.open();
        const auto before=f.compare();const auto a=review_row(d::plan_create_module(f.view(),f.image,before.inputs),"ta");
        need(a.at("note")=="2 pointers in _tableA are left as numbers: +0, +4. You can store the pointer at +4 later with Make relocation in the mapper's Possible pointers panel. "
            "The pointer at +0 points to _count, a static that module Other owns, and a relocation to it would stop Export module.","The note on mixed pointers is wrong",&a);
    }
    Fixture f;counted(f);
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta");const auto left=only_number(a);
    need(left.at("code")=="static-elsewhere" && left.at("reason")=="The pointer at +0 points to _count, a static that module Other owns. A relocation to it would stop Export module, so it is left as a number.",
        "A static of another module was reported wrongly",&left);
    need(a.at("note")=="1 pointer in _tableA is left as a number. It points to _count, a static that module Other owns, and a relocation to it would stop Export module.",
        "The note on a static of another module must not send the user to Make relocation",&a);
    const std::vector<StableId> ticks{"ta","tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
    const auto diagnostics=check_project(f.editor->draft(),{},&f.image);
    need(std::ranges::none_of(diagnostics,[](const auto& d){return d.code=="external-local-symbol";}) && !has_reference_at(f.editor->draft(),0x3080),"A relocation to another module's static was stored");
}
// _gArr+0 points to _after, a static the same object defines.
void unowned_static(Fixture& f) {
    f.original.symbol("after").binding=SymbolBinding::Local;f.original.put_word(0x3000,f.original.base()+0x3048);
    Bytes data;for(const unsigned value:{0u,0x20u,0x30u,0x40u,0x77u})data.u(value,4);
    f.write("values.obj",coff({{".data",data,data_flags,{{0,1,dir32}}}},{{"_gArr",0,1,external},{"_after",16,1,static_symbol}}));
}
void pointer_to_an_unowned_static_follows_the_selection() {
    Fixture f;unowned_static(f);f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto g=review_row(plan,"gArr");
    need(g.at("ticked")==true && review_row(plan,"after").at("ticked")==true && !g.contains("left_as_numbers")
        && g.at("note")=="The pointer at +0 points to _after, a static in this object. It is stored only if _after is added too.","The pointer to a ticked static was not stored with its note",&g);
    // The review learns which static each stored pointer needs, so its counts follow an untick of _after.
    need(g.at("pointers_to_statics")==Json::array({Json{{"offset",0},{"static","after"}}}),"The pointer's static is not listed",&g);
    need(plan.preview().at("counts").at("relocations")==1,"The pointer to the ticked static was not stored",&plan.preview().at("counts"));
    for(const auto& change:plan.preview().at("changes"))
        if(change.at("kind")=="review-symbol" && change.at("symbol")=="gArr")
            need(!change.contains("pointers_to_statics") && change.at("pointers_to_statics_count")==1,"A review change row must count its pointers to statics",&change);
    const std::vector<StableId> alone{"gArr"};
    const auto message=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,alone);});
    need(message.find("values.obj: _gArr.")!=std::string::npos && message.find("This symbol's match would be lower.")!=std::string::npos,("Leaving out the static was not refused: "+message).c_str());
    const auto one=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,"gArr");
    const auto row=review_row(one,"gArr");const auto left=only_number(row);
    need(row.at("ticked")==false && row.at("score_drops")==true && left.at("code")=="static-not-ticked" && !row.contains("pointers_to_statics")
        && left.at("reason")=="The pointer at +0 points to _after, a static this object adds, so it is left as a number. Use Create module… on the Object page to store it with _after.","The one-symbol review did not leave the pointer as a number",&row);
    // The one-symbol review has no row for _after, so the note does not ask for a tick there.
    need(row.at("note")=="1 pointer in _gArr is left as a number. It points to _after, a static this object adds. Use Create module… on the Object page to store it with _after.",
        "The note on a static that is not ticked must not send the user to Make relocation",&row);
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,one,alone)),"Ticking the lower row did not apply");
    const auto diagnostics=check_project(f.editor->draft(),{},&f.image);
    need(std::ranges::none_of(diagnostics,[](const auto& d){return d.code=="external-local-symbol";}) && !has_reference_at(f.editor->draft(),0x3000),"A relocation to an unowned static was stored");
}
// The pointer that waits for _after records which static it waits for, so a review can follow the static's tick; a
// pointer left as a number for another reason records no static.
void a_number_waiting_for_a_static_records_the_static() {
    Fixture f;unowned_static(f);f.open();const auto before=f.compare();
    const auto one=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,"gArr");
    const auto left=only_number(review_row(one,"gArr"));
    need(left.at("code")=="static-not-ticked" && left.value("static",std::string{})=="after","The pointer does not record the static it waits for",&left);
    Fixture g;two_tables(g);g.write("tables.obj",tables_object());g.open();const auto report=g.compare();
    const auto other=only_number(review_row(d::plan_create_module(g.view(),g.image,report.inputs),"tb"));
    need(other.at("code")=="disagrees" && !other.contains("static"),"A pointer that does not agree records a static",&other);
}
// When the object has a module, the one-symbol note sends the user to the Object page's button with the count the
// workspace shows on it: the rows a review of the whole object can tick.
void one_symbol_note_uses_the_object_page_button() {
    Fixture f;unowned_static(f);f.original.project.modules.push_back({"values","values","values.obj"});f.open();
    const auto before=f.compare();
    const std::array<std::string,1> object{"values.obj"};
    const auto counted=d::plan_create_module(f.view(),f.image,before.inputs,object,nullptr,{},d::CreateModulePreview::CountOnly);
    std::size_t rows=0,relocations=0;
    for(const auto& row:counted.preview().at("objects").at(0).at("review_rows")) {
        rows+=row.value("selectable",false);
        if(row.contains("relocations")) for(const auto& relocation:row.at("relocations")) relocations+=relocation.value("selectable",false);
    }
    need(rows==2 && relocations==0,"The workspace's count of the object is not two symbols",&counted.preview());
    const auto one=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,"gArr");
    const auto row=review_row(one,"gArr");const auto left=only_number(row);
    need(left.at("code")=="static-not-ticked" && left.at("reason")=="The pointer at +0 points to _after, a static this object adds, so it is left as a number. "
        "Use Add 2 symbols to module values… on the Object page to store it with _after.","The one-symbol reason does not use the Object page's button",&row);
    need(row.at("note")=="1 pointer in _gArr is left as a number. It points to _after, a static this object adds. "
        "Use Add 2 symbols to module values… on the Object page to store it with _after.","The one-symbol note does not use the Object page's button",&row);
}
void overlapping_fields_and_large_addends_are_numbers() {
    {
        // A real object with overlapping fields is not compared to the end, so the capture is edited: _tableA's
        // second field moves from +4 to +2.
        Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
        auto capture=edit_capture(before);auto& table=captured(*capture,"ta");
        for(auto& field:table.fields) if(field.offset==4) field.offset=2;
        for(auto& field:table.data_fields) if(field.offset==4) field.offset=2;
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto row=review_row(plan,"ta");
        need(row.contains("left_as_numbers") && row.at("left_as_numbers").size()==2 && row.at("left_as_numbers")[0].at("code")=="overlap" && row.at("left_as_numbers")[1].at("code")=="overlap"
            && row.at("left_as_numbers")[0].at("reason")=="The pointers at +0 and +2 overlap, so both are left as numbers.","Overlapping pointers were not left as numbers",&row);
        // The panel lists only the word aligned from the table's start, and storing it leaves no room for the other.
        need(row.at("note")=="2 pointers in _tableA are left as numbers: +0, +2. You can store the pointer at +0 later with Make relocation in the mapper's Possible pointers panel.",
            "The note on overlapping pointers is wrong",&row);
        const std::vector<StableId> ticks{"ta","tb"};
        need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
        need(!has_reference_at(f.editor->draft(),0x3080) && !has_reference_at(f.editor->draft(),0x3082),"An overlapping pointer was stored");
        need(check_project(f.editor->draft(),{},&f.image).empty(),"Overlapping pointers fail Check");
    }
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    auto capture=edit_capture(before);auto& table=captured(*capture,"ta");
    for(auto& field:table.fields) if(field.offset==4) field.addend=0x100000000;
    for(auto& field:table.data_fields) if(field.offset==4) field.your_addend=0x100000000;
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto left=only_number(review_row(plan,"ta"));
    need(left.at("code")=="addend" && left.at("reason")=="The pointer at +4 points too far from _g to store as a relocation, so it is left as a number.","A large addend was reported wrongly",&left);
    const std::vector<StableId> ticks{"ta","tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
    need(!has_reference_at(f.editor->draft(),0x3084) && check_project(f.editor->draft(),{},&f.image).empty(),"A large addend was stored");
}
void code_fields_keep_todays_behaviour() {
    Fixture f;std::erase_if(f.original.project.symbols,[](const auto& s){return s.id=="unknown" || s.id=="q";});
    f.write();f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    std::size_t unbound=0;
    for(const auto& symbol:plan.preview().at("objects")[0].at("symbols")) if(symbol.at("symbol")=="h")
        for(const auto& field:symbol.at("relocations")) unbound+=field.at("target")=="";
    need(unbound==2,"Code fields with no target must still be stored",&plan.preview());
    auto capture=edit_capture(before);captured(*capture,"f").fields.front().state=d::ReferenceState::Observed;
    const auto edited=d::plan_create_module(f.view(),f.image,before.inputs);
    need(edited.preview().at("counts").at("modules")==0 && edited.preview().dump().find("has a data field that is not yet a relocation")!=std::string::npos,
        "A code field the comparison did not settle must still leave the object alone",&edited.preview());
}
void fixed_value_refusals_stay_whole_object() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,7);
    f.original.project.required_features["absolute-references"]=1;f.original.project.schema_version=std::max(3u,f.original.project.schema_version);
    ProjectSymbol fixed;fixed.id="abs";fixed.name="_abs";fixed.kind=SymbolKind::Data;fixed.binding=SymbolBinding::External;fixed.absolute_value=5;f.original.project.symbols.push_back(fixed);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_abs",7,-1,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("modules")==0 && plan.preview().dump().find("uses a different fixed value for _abs")!=std::string::npos,
        "A different fixed value must leave the whole object alone",&plan.preview());
}
void stale_preview_is_refused() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    Observe observe;auto& reads=observed_reads;
    f.editor->apply("Rename",[](Project& p){std::ranges::find(p.symbols,"h",&ProjectSymbol::id)->name="_renamed";});
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,plan);})=="The mapping changed. Preview Create module again.","A mapping edit after the preview was not refused");
    need(f.editor->undo(),"Cannot undo the rename");
    // A change to the settings files alone is named as such, with the same step.
    f.editor->apply("Settings",[](Project& p){p.diff_configuration=with_diff_setting(p.diff_configuration,{"criteria","type"},true,DiffSettingsFile::Shared);});
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,plan);})=="The settings in diff.toml or .local/diff.toml changed. Preview Create module again.",
        "A settings change after the preview was not named");
    need(d::create_module_preview_changed(f.view(),plan,"Review")=="The settings in diff.toml or .local/diff.toml changed. Review Create module again.",
        "The review's sentence for a settings change is wrong");
    need(f.editor->undo() && d::create_module_preview_changed(f.view(),plan).empty(),"Undoing the settings change did not restore the preview");
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}},body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0})));
    const std::vector<StableId> ticks{"ta","tb"};
    const auto message=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,ticks);});
    need(message.find("changed")!=std::string::npos && message.find("failed")==std::string::npos && message.find("unreadable")==std::string::npos,("A rewritten object was not refused as changed: "+message).c_str());
    need(f.editor->draft().modules.empty() && reads.empty(),"A refused preview changed the mapping or read a compiler output");
}
// Each plan has the records digest of the mapping it was built against, whether it reuses the comparison's digests or
// hashes the mapping itself. Only the records digest tells a settings change from a mapping change, so a stale one
// reads as "The mapping changed".
void each_plan_has_the_records_digest_of_its_mapping() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();
    const auto settings=[&]{f.editor->apply("Settings",[](Project& p){p.diff_configuration=with_diff_setting(p.diff_configuration,{"criteria","type"},true,DiffSettingsFile::Shared);});};
    const auto settings_changed="The settings in diff.toml or .local/diff.toml changed. Preview Create module again.";
    const auto mapping_changed="The mapping changed. Preview Create module again.";
    const auto first_comparison=f.compare();
    const auto first=d::plan_create_module(f.view(),f.image,first_comparison.inputs);
    const auto first_records=d::create_module_records_digest(f.view());
    f.editor->apply("Rename",[](Project& p){std::ranges::find(p.symbols,"h",&ProjectSymbol::id)->name="_renamed";});
    need(d::create_module_records_digest(f.view())!=first_records,"A rename did not change the records digest");
    need(refusal([&]{(void)d::plan_create_module(f.view(),f.image,first_comparison.inputs);})==mapping_changed,"A plan of the older comparison was not refused");
    const auto second_comparison=f.compare();
    const auto second=d::plan_create_module(f.view(),f.image,second_comparison.inputs);
    need(d::create_module_preview_changed(f.view(),second).empty(),"The plan of the renamed mapping is out of date at once");
    need(d::create_module_preview_changed(f.view(),first)==mapping_changed,"The first plan is not out of date");
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,first);})==mapping_changed,"Apply of the first plan was not refused");
    settings();
    need(d::create_module_preview_changed(f.view(),second)==settings_changed,"The second plan has a records digest of another mapping");
    need(f.editor->undo() && f.editor->undo(),"Cannot undo the settings change and the rename");
    need(d::create_module_preview_changed(f.view(),first).empty() && d::create_module_preview_changed(f.view(),second)==mapping_changed,
        "Undo did not bring back the first plan's mapping");
    // A plan of the first comparison on a later revision with the same records hashes the mapping itself.
    const auto again=d::plan_create_module(f.view(),f.image,first_comparison.inputs);
    settings();
    need(d::create_module_preview_changed(f.view(),again)==settings_changed,"A plan on a later revision has another mapping's records digest");
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,again);})==settings_changed,"Apply after a settings change was not refused");
}
void object_being_written_is_refused_as_changed() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    Observe observe;auto& reads=observed_reads;
    auto bytes=tables_object();bytes.resize(bytes.size()/2);f.write("tables.obj",bytes);
    const std::vector<StableId> ticks{"ta","tb"};
    const auto message=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,ticks);});
    need(message.find("changed or moved after the preview")!=std::string::npos,("An object being written was not refused as changed: "+message).c_str());
    need(f.editor->draft().modules.empty() && reads.empty(),"A refused preview changed the mapping or compared the object");
}
std::vector<std::byte> renamed_tables() {
    return coff({{".data",body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}),data_flags,{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}}}},
        {{"_tableA",0,1,external},{"_tableX",8,1,external},{"_f",0,0,external},{"_g",0,0,external}});
}
// The comparison's rows by your object's symbol name.
std::map<std::string,Json> rows_by_name(const d::ImageModeReport& report) {
    const auto document=Json::parse(report.json);std::map<std::string,Json> rows;
    for(const auto& row:document.at("symbols")) rows[row.at("name").get<std::string>()]=row;
    return rows;
}
void renamed_data_before_compare_is_not_offered() {
    const auto paired=[](Fixture& f) {
        two_tables(f);f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:tables.obj","tb","_tableB");
    };
    {
        // Before the rename the saved pair is what pairs _tableB.
        Fixture f;paired(f);f.write("tables.obj",tables_object());f.open();
        const auto rows=rows_by_name(f.compare());
        need(rows.at("_tableB").contains("saved_pair") && rows.at("_tableB").at("saved_pair").at("target")=="tb","The saved pair does not pair _tableB",&rows.at("_tableB"));
    }
    Fixture f;paired(f);
    f.write("tables.obj",renamed_tables());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    // The saved pair names _tableB, which your object no longer defines, so _tableX has no pair.
    const auto rows=rows_by_name(before);
    need(rows.at("_tableX").at("symbol_id").is_null() && std::ranges::none_of(rows,[](const auto& row){return row.second.contains("saved_pair");}),
        "The renamed table was paired",&rows.at("_tableX"));
    for(const auto& object:plan.preview().at("objects")) for(const auto& row:object.at("review_rows"))
        need(row.at("symbol")!="tb" || row.at("selectable")==false,"A renamed table was offered",&row);
    need(plan.preview().at("counts").at("symbols")==1,"Only _tableA must be offered",&plan.preview().at("counts"));
}
void renamed_data_after_preview_is_refused_by_its_stamp() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    f.write("tables.obj",renamed_tables());
    fs::last_write_time(f.objects/"tables.obj",fs::last_write_time(f.objects/"tables.obj")+std::chrono::seconds(2));
    const std::vector<StableId> ticks{"ta","tb"};
    const auto message=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,ticks);});
    need(message.find("changed or moved after the preview. Compare this object again and open a new preview.")!=std::string::npos,("A renamed object was not refused: "+message).c_str());
    need(f.editor->draft().modules.empty(),"A refused preview changed the mapping");
}
void module_rename_between_preview_and_apply_is_refused() {
    Fixture f;two_tables(f);f.original.project.modules.push_back({"tables","tables","tables.obj"});
    f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    f.editor->apply("Rename module",[](Project& p){p.modules.front().name="renamed";});
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,plan);})=="The mapping changed. Preview Create module again.","A module rename after the preview was not refused");
    need(std::ranges::all_of(f.editor->draft().symbols,[](const auto& s){return s.contribution_id.empty();}),"A refused preview changed the mapping");
    const auto again=f.compare();
    need(d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,again.inputs)),"A new preview did not apply");
}
void same_static_name_in_two_objects() {
    const auto object=tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_dup",16,1,static_symbol}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}},
        body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x61,0,0,0}));
    {
        Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x3060);f.write("tables.obj",object);f.open();
        const auto before=f.compare();const auto left=only_number(review_row(d::plan_create_module(f.view(),f.image,before.inputs),"tb"));
        need(left.at("code")=="name-not-unique" && left.at("reason")=="The pointer at +4 points to _dup in your object, and the mapping has 2 symbols called _dup, so it is left as a number.","Two statics of one name were reported wrongly",&left);
    }
    Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x3060);
    std::erase_if(f.original.project.symbols,[](const auto& s){return s.id=="dup-2";});
    f.original.project.modules.push_back({"b","B","b.obj"});
    f.original.project.contributions.push_back({"owned","b",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});
    f.original.symbol("dup-1").contribution_id="owned";
    f.write("tables.obj",object);f.open();const auto before=f.compare();
    const auto left=only_number(review_row(d::plan_create_module(f.view(),f.image,before.inputs),"tb"));
    need(left.at("code")=="static-elsewhere" && left.at("reason")=="The pointer at +4 points to _dup, a static that module B owns. A relocation to it would stop Export module, so it is left as a number.",
        "The static of another module was reported wrongly",&left);
}
// A capture edited to point a data field at a fold member: the mapping has no symbol for it, so it is never stored.
void folded_target_is_never_stored() {
    Fixture f;two_tables(f);
    auto& p=f.original.project;p.schema_version=2;
    p.modules.push_back({"other","Other","other.obj"});
    p.contributions.push_back({"g-code","other",p.sections.front().id,Rva{0x1010},16,SectionKind::Code,16});
    f.original.symbol("g").contribution_id="g-code";f.original.symbol("g").size=16;
    p.extra_tables={{"sources.csv",{"id","label","sha256","records"},{{"declarations","Synthetic declarations",sha256("Synthetic declarations"),"2"}}},
        {"evidence/idrange-00000000-100000000.csv",{"id","kind","entity","source","record","detail"},
            {{"proof-a","fold-correspondence","g","declarations","1","Reviewed declaration A"},
             {"proof-b","fold-correspondence","g","declarations","2","Reviewed declaration B"}}}};
    p.fold_groups={{"group","g","g-code",Rva{0x1010},16,"proof-a","declarations:1",{}}};
    p.fold_members={{"member-a","group","decl:A","_A",{},SymbolBinding::External,16,NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-a","declarations:1"},
                    {"member-b","group","decl:B","_B",{},SymbolBinding::External,16,NameEvidence::Documented,DeclarationStatus::Reviewed,"proof-b","declarations:2"}};
    const auto image=parse_pe(f.original.bytes);p.image.sha256=image.sha256();
    const auto proof=preview_fold_verification(p,image,"group");
    need(proof.valid,"The synthetic fold did not verify");
    verify_fold(p,image,"group",proof.dependency_digest);
    f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    auto capture=edit_capture(before);auto& table=captured(*capture,"ta");
    for(auto& field:table.fields) if(field.offset==4) {field.native_target="member-a";field.target_name="_A";}
    for(auto& field:table.data_fields) if(field.offset==4) {field.your_target_id="member-a";field.your_target="_A";}
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta");const auto left=only_number(a);
    need(left.at("code")=="folded" && left.at("reason")=="The pointer at +4 points to _A, a folded function. A relocation to it cannot be stored yet, so it is left as a number.",
        "A fold member target was reported wrongly",&left);
    need(a.at("note")=="1 pointer in _tableA is left as a number. It points to _A, a folded function, and a relocation to it cannot be stored yet.",
        "The note on a folded function must not send the user to Make relocation",&a);
    const std::vector<StableId> ticks{"ta","tb"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,ticks)),"The tables were not added");
    need(!has_reference_at(f.editor->draft(),0x3084),"A relocation to a fold member was stored");
}
void target_in_another_object_or_a_library() {
    for(const bool library:{false,true}) {
        Fixture f;two_tables(f);
        if(!library) {
            f.original.project.modules.push_back({"other","Other","other.obj"});
            f.original.project.contributions.push_back({"g-code","other",f.original.project.sections.front().id,Rva{0x1010},16,SectionKind::Code,16});
            f.original.symbol("g").contribution_id="g-code";
        }
        // A library member is compared only when its symbols pair by name, so in the library _g has no module yet.
        const auto callee=coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}}},{{"_g",0,1,external,function_type}});
        if(library) {
            std::vector<std::byte> archive;for(char c:std::string_view("!<arch>\n"))archive.push_back(std::byte(c));
            testing::archive_append(archive,"other.obj/",callee);f.write("lib/other.lib",archive);
        } else f.write("other.obj",callee);
        f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_nowhere",0,0,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}));
        f.open();const auto before=f.compare();const std::vector<std::string> keys{"tables.obj"};
        // The comparison read _g from the library's member, not from a loose object.
        const auto callee_input=std::ranges::find_if(edit_capture(before)->objects,[](const auto& object){
            return std::ranges::any_of(object.symbols(),[](const auto& symbol){return symbol.object_name=="_g";});});
        need(callee_input!=edit_capture(before)->objects.end(),"The comparison did not read _g from any object");
        if(library) need(callee_input->path=="lib/other.lib" && !callee_input->member.empty(),"_g was not compared from the library's member");
        else need(callee_input->path=="other.obj" && callee_input->member.empty(),"_g was not compared from other.obj");
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);
        need(!review_row(plan,"ta").contains("left_as_numbers") && only_number(review_row(plan,"tb")).at("code")=="no-symbol","A target in another object was not stored",&plan.preview());
        need(d::apply_create_module(*f.editor,f.image,plan),"The tables were not added");
        const auto stored=std::ranges::find(f.editor->draft().references,Rva{0x3084},&ProjectReference::source);
        need(stored!=f.editor->draft().references.end() && stored->target_id=="g",library?"The pointer to a function in a library member was not stored":"The pointer to a function another module owns was not stored");
        need(check_project(f.editor->draft(),{},&f.image).empty(),"The created module does not pass Check");
    }
}
// Module tables already owns both tables, with no relocations in them. With agree set, all four of your pointers
// agree with the original (0x3094 is _g); otherwise _tableB+4 does not (0x3094 is _h).
void owned_tables(Fixture& f,bool agree=true) {
    two_tables(f);if(agree) f.original.put_word(0x3094,f.original.base()+0x1010);
    auto& p=f.original.project;const auto section=p.sections.back().id;
    p.modules.push_back({"tables","tables","tables.obj"});
    p.contributions.push_back({"ta-bytes","tables",section,Rva{0x3080},8,SectionKind::Data,1});
    p.contributions.push_back({"tb-bytes","tables",section,Rva{0x3090},8,SectionKind::Data,1});
    f.original.symbol("ta").contribution_id="ta-bytes";f.original.symbol("tb").contribution_id="tb-bytes";
}
Json proofs(const d::CreateModulePlan& plan,std::string_view symbol) {
    return review_row(plan,symbol).value("relocations",Json::array());
}
Json proof_at(const d::CreateModulePlan& plan,std::string_view symbol,std::uint32_t offset) {
    for(const auto& row:proofs(plan,symbol)) if(row.at("offset")==offset) return row;
    need(false,"The review has no relocation row at the offset",&plan.preview());return {};
}
std::size_t change_rows(const d::CreateModulePlan& plan,std::string_view kind) {
    return static_cast<std::size_t>(std::ranges::count_if(plan.preview().at("changes"),[&](const auto& row){return row.at("kind").template get<std::string>()==kind;}));
}
const ProjectReference* reference_at(const Project& p,std::uint32_t rva) {
    const auto at=std::ranges::find(p.references,Rva{rva},&ProjectReference::source);
    return at==p.references.end()?nullptr:&*at;
}
void owned_data_lists_relocations_your_object_proves() {
    Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();
    Observe observe;auto& reads=observed_reads;
    const auto before=d::collect_create_module(f.view(),f.image,f.options);reads.clear();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto base=f.original.base();
    const std::array<std::tuple<const char*,std::uint32_t,std::uint32_t,const char*,const char*>,4> expected{{
        {"ta",0,0x3080,"f","_f"},{"ta",4,0x3084,"g","_g"},{"tb",0,0x3090,"f","_f"},{"tb",4,0x3094,"g","_g"}}};
    for(const auto& [symbol,offset,source,target,name]:expected) {
        const auto row=proof_at(plan,symbol,offset);
        need(row.at("change")=="add" && row.at("before")=="number" && row.at("selectable")==true && row.at("ticked")==true
            && row.at("source")==source && row.at("target")==target && row.at("target_name")==name && row.at("addend")==0
            && row.at("original_value")==base+(std::string_view(name)=="_f"?0x1000u:0x1010u) && row.at("reason")=="" && row.at("code")==""
            && row.at("id").get<std::string>().starts_with("create-field-"),"A proven relocation row is wrong",&row);
    }
    need(proofs(plan,"ta").size()==2 && proofs(plan,"tb").size()==2,"Each table must list its two pointers",&plan.preview());
    need(review_row(plan,"ta").at("selectable")==false && review_row(plan,"ta").at("reason")=="This module already owns this symbol.",
        "The owned table's own row changed",&plan.preview());
    const auto& counts=plan.preview().at("counts");
    need(counts==Json{{"modules",0},{"allocations",0},{"symbols",0},{"relocations",4}},"The counts are wrong",&counts);
    need(change_rows(plan,"review-relocation")==4,"One change row per proven relocation",&plan.preview());
    for(const auto& change:plan.preview().at("changes")) {
        if(change.at("kind")=="review-symbol") need(!change.contains("relocations") && change.at("relocations_count")==2,"A review change row must count its relocations",&change);
        if(change.at("kind")=="relocation") need(change.at("proven")==true && change.at("change")=="add" && change.at("new")==true,"An applied proven relocation row is wrong",&change);
    }
    need(change_rows(plan,"relocation")==4 && change_rows(plan,"source")==1,"The proven relocations are not listed as changes",&plan.preview());
    need(d::apply_create_module(*f.editor,f.image,plan),"The proven relocations were not added");
    need(reads.empty(),"Plan or apply read a compiler output");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==4,"Apply did not store four relocations");
    for(const auto& [symbol,offset,source,target,name]:expected) {
        const auto* stored=reference_at(draft,source);
        need(stored && stored->target_id==target && stored->addend==0 && stored->state==diffzilla::ReferenceState::Accepted
            && stored->contribution_id==(std::string_view(symbol)=="ta"?"ta-bytes":"tb-bytes") && stored->kind==RelocationKind::Dir32,
            "A proven relocation was stored wrongly");
    }
    need(check_project(draft,{},&f.image).empty(),"The proven relocations do not pass Check");
    // Relocations alone add no module, symbol or allocation: no Create module record, so no newer build is needed.
    need(change_rows(plan,"evidence")==0,"A relocation-only change lists a Create module record",&plan.preview());
    need(std::ranges::none_of(draft.extra_tables,[](const auto& table){
            return std::ranges::any_of(table.rows,[](const auto& row){return row.size()==6 && row[1]=="create-module-v1";});})
        && !draft.required_features.contains("create-module"),"A relocation-only change wrote a Create module record");
    f.options.retained=before.inputs;f.options.changed_only=true;
    const auto old=scores(before),now=scores(f.compare());
    for(const auto* key:{"tables.obj:_tableA","tables.obj:_tableB"})
        need(old.at(key).at("strict_percent").get<double>()<100 && now.at(key).at("strict_percent")==100.0,"The proven relocations did not raise the match to 100%",&now);
    need(f.editor->undo_labels()==std::vector<std::string>{"Add 4 relocations to module tables"},"The undo step is wrong");
    need(f.editor->undo() && f.editor->draft().references.empty(),"Undo did not remove the proven relocations");
    need(f.editor->redo() && f.editor->draft().references.size()==4,"Redo did not add the proven relocations again");
}
void owned_data_rows_follow_existing_records() {
    {
        Fixture f;owned_tables(f);auto& refs=f.original.project.references;
        refs.push_back({"same","ta-bytes",Rva{0x3080},RelocationKind::Dir32,"f",0,Rva{0x1000},diffzilla::ReferenceState::Accepted});
        refs.push_back({"other","ta-bytes",Rva{0x3084},RelocationKind::Dir32,"h",-0x10,Rva{0x1010},diffzilla::ReferenceState::Accepted});
        refs.push_back({"struck","tb-bytes",Rva{0x3090},RelocationKind::Dir32,"f",0,Rva{0x1000},diffzilla::ReferenceState::Rejected});
        refs.push_back({"open","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
        f.write("tables.obj",tables_object());f.open();
        need(std::ranges::any_of(check_project(f.editor->draft(),{},&f.image),[](const auto& d){return d.code=="relocation-without-target";}),
            "The fixture's relocation with no target is not reported");
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"ta").size()==1 && proofs(plan,"tb").size()==1,"Only the other target and the missing target need rows",&plan.preview());
        const auto other=proof_at(plan,"ta",4);
        need(other.at("change")=="none" && other.at("before")=="other-target" && other.at("before_target")=="_h-10" && other.at("selectable")==false
            && other.at("ticked")==false && other.at("id")=="other" && other.at("code")=="other-target"
            && other.at("reason")=="The mapping's relocation at +4 points to _h-10. Change relocation target… on the Symbol page changes it.",
            "A relocation with another target must not be changed",&other);
        const auto open=proof_at(plan,"tb",4);
        need(open.at("change")=="give-target" && open.at("before")=="no-target" && open.at("selectable")==true && open.at("ticked")==true
            && open.at("id")=="open" && open.at("target")=="g"
            && open.at("reason")=="The mapping's relocation at +4 has no target. Ticking gives it _g as its target.","A relocation with no target must get one",&open);
        const auto b=review_row(plan,"tb");const auto left=only_number(b);
        need(left.at("code")=="struck-out" && left.at("offset")==0 && left.at("reason")=="You struck out the relocation at +0, so the pointer is left as a number."
            && b.at("note")=="1 pointer in _tableB is left as a number. You struck out the relocation there. Restore relocation in the mapper's Possible pointers panel stores it again.",
            "The struck-out place was reported wrongly",&b);
        const auto& counts=plan.preview().at("counts");
        need(counts.at("relocations")==0 && counts.at("relocations_changed")==1 && counts.at("relocations_in_mapping")==1 && counts.at("left_as_numbers")==1
            && !counts.contains("relocations_not_agreeing"),"The counts are wrong",&counts);
        need(d::apply_create_module(*f.editor,f.image,plan),"The missing target was not given");
        const auto& draft=f.editor->draft();
        const auto find=[&](std::string_view id){return *std::ranges::find(draft.references,id,&ProjectReference::id);};
        need(draft.references.size()==4 && find("open").target_id=="g" && find("open").addend==0 && find("other").target_id=="h"
            && find("struck").state==diffzilla::ReferenceState::Rejected && find("same").target_id=="f","Apply changed the wrong records");
        need(std::ranges::none_of(check_project(draft,{},&f.image),[](const auto& d){return d.code=="relocation-without-target";}),
            "The relocation with no target is still reported");
        need(f.editor->undo_labels()==std::vector<std::string>{"Give 1 relocation its target in module tables"},"The undo step is wrong");
    }
    // Your pointer at _tableB+4 does not agree, and the mapping has a relocation there made by hand.
    Fixture f;owned_tables(f,false);
    f.original.project.references.push_back({"hand","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"h",0,Rva{0x1020},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto b=review_row(plan,"tb");
    need(!b.contains("left_as_numbers") && b.at("note")=="1 pointer in _tableB does not agree with the original. The mapping's relocation there is not changed."
        && proofs(plan,"tb").size()==1 && proof_at(plan,"tb",0).at("change")=="add","A relocation made by hand was reported wrongly",&b);
    need(plan.preview().at("counts").at("relocations_not_agreeing")==1 && plan.preview().at("counts").at("relocations")==3,"The counts are wrong",&plan.preview().at("counts"));
    need(d::apply_create_module(*f.editor,f.image,plan),"The proven relocations were not added");
    const auto* hand=reference_at(f.editor->draft(),0x3094);
    need(hand && hand->id=="hand" && hand->target_id=="h" && f.editor->draft().references.size()==4,"The relocation made by hand was changed");
}
void owned_data_fixed_value_row_cannot_be_ticked() {
    Fixture f;owned_tables(f);f.original.put_word(0x3094,7);
    f.original.project.required_features["absolute-references"]=1;f.original.project.schema_version=std::max(3u,f.original.project.schema_version);
    ProjectSymbol fixed;fixed.id="abs";fixed.name="_abs";fixed.kind=SymbolKind::Data;fixed.binding=SymbolBinding::External;fixed.absolute_value=7;f.original.project.symbols.push_back(fixed);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_abs",7,-1,external}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=proof_at(plan,"tb",4);
    need(row.at("change")=="none" && row.at("selectable")==false && row.at("ticked")==false && row.at("code")=="fixed-value"
        && row.at("reason")=="The pointer at +4 is the fixed value _abs. Add to module does not store fixed values in data a module already owns.",
        "A fixed value in owned data must not be offered",&row);
    const std::vector<StableId> ticks{row.at("id").get<std::string>()};
    const auto message=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,ticks);});
    need(message=="A ticked row is unavailable. Open a new preview and check its reason.",("Ticking a fixed value was not refused: "+message).c_str());
    need(d::apply_create_module(*f.editor,f.image,plan),"The default relocations were not added");
    need(f.editor->draft().references.size()==3 && !reference_at(f.editor->draft(),0x3094),"A fixed value was stored in owned data");
}
void owned_static_targets_follow_the_module() {
    for(const std::string owner:{"tables","other",""}) {
        Fixture f;owned_tables(f);
        auto& p=f.original.project;
        if(owner=="other") p.modules.push_back({"other","Other","other.obj"});
        if(!owner.empty()) p.contributions.push_back({"count-bytes",owner,p.sections.back().id,Rva{0x30a0},4,SectionKind::Data,1});
        f.original.data("count","_count",0x30a0,4,SymbolBinding::Local);
        if(!owner.empty()) f.original.symbol("count").contribution_id="count-bytes";
        f.original.put_word(0x3080,f.original.base()+0x30a0);
        f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_count",0,0,external}},{{0,4,dir32},{4,3,dir32},{8,2,dir32},{12,3,dir32}}));
        f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto row=proof_at(plan,"ta",0);
        if(owner=="tables") {
            need(row.at("change")=="add" && row.at("ticked")==true && row.at("target")=="count","A pointer to a static this module owns must be offered",&row);
            need(d::apply_create_module(*f.editor,f.image,plan),"The pointer to the module's static was not added");
            const auto* stored=reference_at(f.editor->draft(),0x3080);
            need(stored && stored->target_id=="count","The pointer to the module's static was not stored");
            need(check_project(f.editor->draft(),{},&f.image).empty(),"The pointer to the module's static fails Check");
        } else {
            const auto reason=owner=="other"?"_count is a static that module Other owns. A relocation to it would stop Export module."
                                            :"_count is a static that no module owns. A relocation to it can stop Export module.";
            need(row.at("change")=="none" && row.at("selectable")==false && row.at("code")==(owner=="other"?"static-elsewhere":"static-unowned")
                && row.at("reason")==reason,"A pointer to a static outside the module must not be offered",&row);
            need(d::apply_create_module(*f.editor,f.image,plan),"The other relocations were not added");
            need(!reference_at(f.editor->draft(),0x3080),"A relocation to a static outside the module was stored");
            need(std::ranges::none_of(check_project(f.editor->draft(),{},&f.image),[](const auto& d){return d.code=="external-local-symbol";}),
                "Check reports a relocation to a static outside its module");
        }
    }
}
// _h reads 0x3100, which has no name and is in the range that the mapping gives to a static of another module.
void code_after_another_modules_static_gets_no_target() {
    Fixture f;
    std::erase_if(f.original.project.symbols,[](const auto& s){return s.id=="q";});
    f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"counter","other",f.original.project.sections.back().id,Rva{0x30f0},0x20,SectionKind::Data,1});
    f.original.data("count","_count",0x30f0,0x20,SymbolBinding::Local);f.original.symbol("count").contribution_id="counter";
    f.write();f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(d::apply_create_module(*f.editor,f.image,plan),"The module was not added");
    // A scan looks for the target again, and must not find the static either.
    f.editor->apply("Scan",[&](Project& p){for(const auto& m:std::vector(p.modules)) if(m.id!="other") (void)scan_references(p,f.image,{m.id});});
    const auto* stored=reference_at(f.editor->draft(),0x1026);
    need(stored && stored->target_id.empty() && stored->observed_target==Rva{0x3100},"The relocation to an address without a name got the static of another module as its target");
    need(std::ranges::none_of(check_project(f.editor->draft(),{},&f.image),[](const auto& d){return d.code=="external-local-symbol";}),
        "Check reports a relocation to a static outside its module");
}
void owned_data_of_another_module_is_not_offered() {
    Fixture f;owned_tables(f);
    auto& p=f.original.project;p.modules.push_back({"other","Other","other.obj"});
    for(auto& c:p.contributions) if(c.module_id=="tables") c.module_id="other";
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto& object=plan.preview().at("objects").at(0);
    need(object.at("in_another_module").size()==2 && object.at("module").at("id")=="","The tables must stay in another module",&object);
    need(proofs(plan,"ta").empty() && proofs(plan,"tb").empty() && change_rows(plan,"review-relocation")==0
        && plan.preview().at("counts").at("relocations")==0 && !plan.preview().at("counts").contains("relocations_in_mapping"),"Another module's data was reviewed",&plan.preview());
    need(!d::apply_create_module(*f.editor,f.image,plan) && f.editor->draft().references.empty(),"Another module's data was changed");
}
void renamed_target_is_a_number_then_a_proven_relocation() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x1010);
    // Your code renamed _g to _Beta; the mapping still calls it _g.
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_Beta",0,0,external}}));f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto left=only_number(review_row(plan,"ta"));
    need(left.at("code")=="no-symbol" && left.at("your_target")=="_Beta" && left.at("original_target")=="_g","The renamed target must be a number",&left);
    need(d::apply_create_module(*f.editor,f.image,plan) && f.editor->draft().references.size()==2,"The tables were not added");
    // Apply name gives the original address your name; the symbol does not change its ID.
    f.editor->apply("Apply name",[](Project& p){std::ranges::find(p.symbols,"g",&ProjectSymbol::id)->name="_Beta";});
    const auto again=f.compare();const auto proven=d::plan_create_module(f.view(),f.image,again.inputs);
    for(const auto* symbol:{"ta","tb"}) {
        const auto row=proof_at(proven,symbol,4);
        need(row.at("change")=="add" && row.at("ticked")==true && row.at("target")=="g" && row.at("target_name")=="_Beta","The renamed target was not proven",&row);
    }
    need(d::apply_create_module(*f.editor,f.image,proven),"The proven relocations were not added");
    for(const auto rva:{0x3084u,0x3094u}) {
        const auto* stored=reference_at(f.editor->draft(),rva);
        need(stored && stored->target_id=="g","A proven relocation lost the symbol's stable ID");
    }
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The proven relocations do not pass Check");
}
void masks_do_not_change_proof_rows() {
    const auto rows=[](bool masked) {
        Fixture f;owned_tables(f);
        if(masked) {
            for(const auto* symbol:{"ta","tb"}) {
                DiffMask mask;mask.id=std::string("bytes-")+symbol;mask.image_sha256=parse_pe(f.original.bytes).sha256();mask.unit="tables";
                mask.symbol=symbol;mask.size=8;mask.note="Synthetic mask";
                f.original.project.diff_configuration=with_diff_mask(f.original.project.diff_configuration,mask);
            }
        }
        f.write("tables.obj",tables_object());f.open();
        const auto before=f.compare();
        const auto& table=captured(*edit_capture(before),"ta");
        need(table.score.percentages[0] && *table.score.percentages[0]<100,"The table's match must be below 100%");
        if(masked) need(table.score.percentages[2]!=table.score.percentages[0],"The mask was not applied to the table");
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        Json out=Json::array();
        for(const auto* symbol:{"ta","tb"}) for(auto row:proofs(plan,symbol)) {row.erase("id");out.push_back(row);}
        return out;
    };
    const auto plain=rows(false);
    need(plain.size()==4 && rows(true)==plain,"A mask changed the relocations your object proves",&plain);
}
void only_symbol_route_lists_one_symbol() {
    Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,"tb");
    const auto& review=plan.preview().at("objects").at(0).at("review_rows");
    need(review.size()==1 && review.at(0).at("symbol")=="tb" && review.at(0).at("relocations").size()==2,"The one-symbol review lists other rows",&plan.preview());
    need(plan.preview().at("counts").at("relocations")==2 && change_rows(plan,"review-relocation")==2,"The one-symbol review counts other rows",&plan.preview());
    need(d::apply_create_module(*f.editor,f.image,plan),"The one-symbol review did not apply");
    need(f.editor->draft().references.size()==2 && reference_at(f.editor->draft(),0x3090) && reference_at(f.editor->draft(),0x3094),"The one-symbol review changed another symbol");
}
void proof_ticks_are_checked() {
    Fixture f;owned_tables(f);
    f.original.project.references.push_back({"other","ta-bytes",Rva{0x3084},RelocationKind::Dir32,"h",-0x10,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const StableId muted=proof_at(plan,"ta",4).at("id").get<std::string>(),open=proof_at(plan,"tb",0).at("id").get<std::string>();
    const std::vector<StableId> unavailable{muted},twice{open,open};
    need(refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,unavailable);})=="A ticked row is unavailable. Open a new preview and check its reason.",
        "A row that cannot be ticked was accepted");
    need(refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,twice);})=="Tick each row only once.","A row ticked twice was accepted");
    need(f.editor->draft().references.size()==1,"A refused tick changed the mapping");
    fs::last_write_time(f.objects/"tables.obj",fs::last_write_time(f.objects/"tables.obj")+std::chrono::seconds(2));
    const auto current=d::current_create_module_plan(f.view(),f.image,plan);
    for(const auto* symbol:{"ta","tb"}) for(const auto& row:proofs(current,symbol))
        need(row.at("selectable")==false && row.at("ticked")==false && row.at("reason").get<std::string>().find("changed or moved")!=std::string::npos,
            "A changed object kept a relocation row",&row);
    need(current.preview().at("counts").at("relocations")==0 && change_rows(current,"review-relocation")==0 && change_rows(current,"relocation")==0,
        "A changed object kept its relocations",&current.preview());
    need(!d::apply_create_module(*f.editor,f.image,plan) && f.editor->draft().references.size()==1,"A changed object's relocations were applied");
}
void proof_only_apply_is_one_undo_step() {
    Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();
    Observe observe;auto& reads=observed_reads;
    const auto before=d::collect_create_module(f.view(),f.image,f.options);reads.clear();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const std::vector<StableId> one{proof_at(plan,"tb",4).at("id").get<std::string>()};
    const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,one);
    need(selected.preview().at("counts")==Json{{"modules",0},{"allocations",0},{"symbols",0},{"relocations",1}},"The selection counts are wrong",&selected.preview());
    need(proof_at(selected,"tb",4).at("ticked")==true && proof_at(selected,"tb",0).at("ticked")==false && proof_at(selected,"tb",0).at("selectable")==true,
        "The selection did not follow the ticks",&selected.preview());
    need(d::apply_create_module(*f.editor,f.image,selected),"A relocation-only selection was not applied");
    need(reads.empty(),"Applying relocations read a compiler output");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==1 && reference_at(draft,0x3094) && reference_at(draft,0x3094)->target_id=="g","Apply did not store the one ticked relocation");
    const auto sources=std::ranges::find(draft.extra_tables,"sources.csv",&CsvDocument::path);
    need(sources!=draft.extra_tables.end() && sources->rows.size()==1 && sources->rows.front().at(1)=="Create module","The source row must be written once");
    need(f.editor->undo_labels()==std::vector<std::string>{"Add 1 relocation to module tables"},"A relocation-only Apply must be one undo step");
    need(check_project(draft,{},&f.image).empty(),"The added relocation does not pass Check");
    need(f.editor->undo() && f.editor->draft().references.empty()
        && std::ranges::none_of(f.editor->draft().extra_tables,[](const auto& t){return t.path=="sources.csv" && !t.rows.empty();}),"Undo did not restore the mapping");
    need(f.editor->redo() && f.editor->draft().references.size()==1,"Redo did not repeat the relocation");
}
// The IDs the command line takes from a preview file: each ticked symbol row and each ticked relocation row.
std::vector<StableId> ticked_in_file(const Json& preview) {
    std::vector<StableId> ticked;
    for(const auto& object:preview.at("objects")) for(const auto& row:object.at("review_rows")) {
        if(row.at("ticked")==true) ticked.push_back(row.at("symbol").get<std::string>());
        for(const auto& relocation:row.value("relocations",Json::array())) if(relocation.at("ticked")==true) ticked.push_back(relocation.at("id").get<std::string>());
    }
    return ticked;
}
// _tableC is a second name for _tableA's bytes: the mapping has both at 0x3080, module tables owns them, and your
// object defines both at one place, so both read the same two pointers.
void two_names_at_one_place_list_each_relocation_once() {
    for(const bool no_target:{false,true}) {
        Fixture f;owned_tables(f);
        f.original.data("tc","_tableC",0x3080,8);f.original.symbol("tc").contribution_id="ta-bytes";
        if(no_target) f.original.project.references.push_back({"open","ta-bytes",Rva{0x3084},RelocationKind::Dir32,"",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
        f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_tableC",0,1,external}}));f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"ta").size()==2 && proofs(plan,"tc").size()==2,"Both names must show the two places",&plan.preview());
        const auto first=proof_at(plan,"ta",4);
        need(first.at("selectable")==true && first.at("ticked")==true && first.at("change")==(no_target?"give-target":"add")
            && (!no_target || first.at("id")=="open"),"The first name must list the relocation",&first);
        for(const auto offset:{0u,4u}) {
            const auto second=proof_at(plan,"tc",offset);
            need(second.at("selectable")==false && second.at("ticked")==false && second.at("change")=="none" && second.at("code")=="listed"
                && second.at("reason")==std::string("_tableA already lists the relocation at ")+(offset?"0x00403084.":"0x00403080.")
                && second.at("id")!=proof_at(plan,"ta",offset).at("id"),"The second name must not list the place again",&second);
        }
        const auto& counts=plan.preview().at("counts");
        need(counts.at("relocations")==(no_target?3:4) && counts.value("relocations_changed",0)==(no_target?1:0),"Each place must be counted once",&counts);
        // The command line's round trip through a preview file ticks each row once.
        const auto ticks=ticked_in_file(plan.preview());
        need(std::set<StableId>(ticks.begin(),ticks.end()).size()==ticks.size(),"The preview file ticks a row twice",&plan.preview());
        const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,ticks,nullptr,plan.digest());
        need(d::apply_create_module(*f.editor,f.image,selected),"The relocations were not added");
        const auto& draft=f.editor->draft();
        std::map<std::uint32_t,std::size_t> per_place;
        for(const auto& r:draft.references) ++per_place[r.source.value];
        need(draft.references.size()==4 && std::ranges::all_of(per_place,[](const auto& place){return place.second==1;}),"A place got two relocations");
        need(!no_target || (reference_at(draft,0x3084)->id=="open" && reference_at(draft,0x3084)->target_id=="g"),"The relocation with no target did not get its target");
        need(check_project(draft,{},&f.image).empty(),"The relocations do not pass Check");
        need(f.editor->undo_labels()==std::vector<std::string>{no_target?"Add 3 relocations and give 1 relocation its target in module tables":"Add 4 relocations to module tables"},
            "The undo step is wrong");
    }
}
// _tableC is a second name for _tableA's bytes, and your object defines it apart from _tableA, at +16. Returns the
// object with your pointers at the given offsets of its 24 bytes (0 to 15 _tableA and _tableB, 16 to 23 _tableC) and
// the addend in the bytes of each.
std::vector<std::byte> second_name_object(std::vector<std::array<std::uint32_t,3>> fields,std::map<std::uint32_t,std::uint32_t> addends={}) {
    Bytes data;
    for(std::uint32_t at=0;at<24;) {
        if(const auto addend=addends.find(at);addend!=addends.end()) {data.u(addend->second,4);at+=4;}
        else {data.u(0,1);++at;}
    }
    return tables_object({{"_tableC",16,1,external},{"_f",0,0,external},{"_g",0,0,external},{"_h",0,0,external}},std::move(fields),std::move(data));
}
void second_name(Fixture& f) {
    owned_tables(f);f.original.data("tc","_tableC",0x3080,8);f.original.symbol("tc").contribution_id="ta-bytes";
}
// _tableA proves a relocation to _f at +0 and _tableC one at +2. Both agree with the original, whose word at 0x3082
// is an address too, but their 4 bytes overlap: only the first can be ticked, and Apply never stores both.
void overlapping_relocations_of_two_names_are_not_both_offered() {
    Fixture f;second_name(f);
    const auto base=f.original.base();
    // The bytes at 0x3082 read the image base plus base>>16: the high half of _f's address, then this word's low half.
    f.original.put_word(0x3084,base>>16);
    const auto addend=static_cast<std::uint32_t>(static_cast<std::int64_t>(base>>16)-0x1000);
    f.write("tables.obj",second_name_object({{0,3,dir32},{18,3,dir32}},{{18,addend}}));f.open();
    const auto before=f.compare();
    const auto& evidence=captured(*edit_capture(before),"tc").data_fields;
    need(evidence.size()==1 && evidence.front().offset==2 && evidence.front().agrees,"_tableC's pointer at +2 must agree with the original");
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto first=proof_at(plan,"ta",0),second=proof_at(plan,"tc",2);
    need(first.at("selectable")==true && first.at("ticked")==true && first.at("change")=="add","_tableA's relocation must be offered",&first);
    need(second.at("selectable")==false && second.at("ticked")==false && second.at("change")=="none" && second.at("code")=="listed-overlap"
        && second.at("reason")=="The relocation that _tableA lists at 0x00403080 overlaps the 4 bytes at +2.",
        "A relocation that overlaps another name's must not be offered",&second);
    need(plan.preview().at("counts").at("relocations")==1,"Only one of the two relocations can be counted",&plan.preview().at("counts"));
    // Ticking both is refused before anything is installed.
    const std::vector<StableId> both{first.at("id").get<std::string>(),second.at("id").get<std::string>()};
    need(refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,both);})=="A ticked row is unavailable. Open a new preview and check its reason.",
        "Ticking two overlapping relocations was accepted");
    need(f.editor->draft().references.empty(),"A refused selection changed the mapping");
    need(d::apply_create_module(*f.editor,f.image,plan),"The relocation was not added");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==1 && reference_at(draft,0x3080) && reference_at(draft,0x3080)->target_id=="f","Apply must store only _tableA's relocation");
    const auto diagnostics=check_project(draft,{},&f.image);
    need(std::ranges::none_of(diagnostics,[](const auto& d){return d.code=="overlapping-relocations";}),"Check reports overlapping relocations");
}
// _tableA's pointer at +4 points to _h and does not agree with the original (_g). _tableC's pointer there points to _g
// and agrees, so _tableC lists the relocation and _tableA's pointer there is not a number.
void a_name_that_does_not_agree_leaves_the_place_to_another() {
    Fixture f;second_name(f);
    f.write("tables.obj",second_name_object({{0,3,dir32},{4,5,dir32},{16,3,dir32},{20,4,dir32}}));f.open();
    const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto proved=proof_at(plan,"tc",4);
    need(proved.at("selectable")==true && proved.at("ticked")==true && proved.at("change")=="add" && proved.at("target")=="g",
        "_tableC's relocation at +4 must be offered",&proved);
    const auto listed=proof_at(plan,"ta",4);
    need(listed.at("selectable")==false && listed.at("code")=="listed" && listed.at("reason")=="_tableC already lists the relocation at 0x00403084.",
        "_tableA must show that _tableC lists the place",&listed);
    need(proof_at(plan,"ta",0).at("selectable")==true && proof_at(plan,"tc",0).at("code")=="listed","The first place must be listed once",&plan.preview());
    need(!review_row(plan,"ta").contains("left_as_numbers") && !review_row(plan,"ta").contains("note"),"_tableA's place was left as a number",&plan.preview());
    const auto& counts=plan.preview().at("counts");
    need(counts.at("relocations")==2 && !counts.contains("left_as_numbers") && !counts.contains("relocations_not_agreeing"),"Each place must be counted once",&counts);
    need(d::apply_create_module(*f.editor,f.image,plan),"The relocations were not added");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==2 && reference_at(draft,0x3080)->target_id=="f" && reference_at(draft,0x3084)->target_id=="g",
        "Apply must store _tableA's first relocation and _tableC's second");
    need(check_project(draft,{},&f.image).empty(),"The relocations do not pass Check");
}
// tables.obj and second.obj are both objects of module tables, second.obj through the module's object path in the
// settings. second.obj defines _tableC, a second name for _tableA's bytes, with your pointers at the given fields
// (symbol 1 is _g, 2 is _f), and adds the function _g.
void two_objects_of_one_module(Fixture& f,std::vector<std::array<std::uint32_t,3>> second_fields,std::vector<std::byte> tables) {
    second_name(f);
    f.original.project.diff_configuration=parse_diff_configuration({{"diff.toml","[units.tables]\nobject_path='second.obj'\n"}});
    f.write("second.obj",coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}},
        {".data",body({0,0,0,0,0,0,0,0}),data_flags,std::move(second_fields)}},
        {{"_tableC",0,2,external},{"_g",0,1,external,function_type},{"_f",0,0,external}}));
    f.write("tables.obj",tables);
    f.open();
}
// The code of the first row that second.obj's object row leaves alone, or nothing.
std::string second_object_left_alone(const d::CreateModulePlan& plan) {
    for(const auto& row:plan.preview().at("objects"))
        if(row.at("object").get<std::string>().find("second.obj")!=std::string::npos && !row.value("left_alone",Json::array()).empty())
            return row.at("left_alone").at(0).value("code",std::string{});
    return {};
}
// second.obj comes first and lists the relocations in _tableA's bytes for _tableC, so _tableA cannot list them. With no
// layout rounds, second.obj is left alone and writes nothing: _tableA lists the relocations instead.
void places_of_an_object_left_alone_are_listed_again() {
    Fixture f;two_objects_of_one_module(f,{{0,2,dir32},{4,1,dir32}},tables_object());
    const auto before=f.compare();
    {
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proof_at(plan,"ta",0).at("code")=="listed" && proof_at(plan,"tc",0).at("selectable")==true,
            "The fixture must have _tableC list the place first",&plan.preview());
    }
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto& objects=plan.preview().at("objects");
    const auto first=std::ranges::find_if(objects,[](const auto& row){return row.at("object").template get<std::string>().find("second.obj")!=std::string::npos;});
    need(first!=objects.end() && first->at("left_alone").at(0).at("code")=="layout-rounds-exhausted","second.obj was not left alone",&plan.preview());
    for(const auto offset:{0u,4u}) {
        const auto row=proof_at(plan,"ta",offset);
        need(row.at("selectable")==true && row.at("ticked")==true && row.at("change")=="add","A place stayed listed by an object that writes nothing",&row);
    }
    need(plan.preview().at("counts").at("relocations")==4,"The places were not counted once each",&plan.preview().at("counts"));
    need(d::apply_create_module(*f.editor,f.image,plan),"The relocations were not added");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==4 && reference_at(draft,0x3080)->target_id=="f" && reference_at(draft,0x3084)->target_id=="g",
        "Apply must store _tableA's relocations");
}
// The same review with _tableA's row at +0 unticked. The new plan for the changed ticks leaves second.obj alone again,
// so it has the review's rows and Apply stores every relocation that stays ticked.
void a_changed_tick_leaves_the_same_object_alone() {
    Fixture f;two_objects_of_one_module(f,{{0,2,dir32},{4,1,dir32}},tables_object());
    const auto before=f.compare();
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(second_object_left_alone(plan)=="layout-rounds-exhausted","second.obj was not left alone",&plan.preview());
    auto ticks=ticked_in_file(plan.preview());
    need(std::erase(ticks,proof_at(plan,"ta",0).at("id").get<std::string>())==1,"_tableA's row at +0 was not ticked",&plan.preview());
    const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,ticks,nullptr,plan.digest());
    need(second_object_left_alone(selected)=="layout-rounds-exhausted","The new plan did not leave second.obj alone",&selected.preview());
    const auto unticked=proof_at(selected,"ta",0),ticked=proof_at(selected,"ta",4);
    need(unticked.at("selectable")==true && unticked.at("ticked")==false && ticked.at("selectable")==true && ticked.at("ticked")==true,
        "The new plan's rows differ from the review",&selected.preview());
    need(selected.preview().at("counts").at("relocations")==3,"The new plan does not count the ticked relocations",&selected.preview().at("counts"));
    need(d::apply_create_module(*f.editor,f.image,selected),"The relocations were not added");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==3 && !has_reference_at(draft,0x3080) && reference_at(draft,0x3084)->target_id=="g"
        && has_reference_at(draft,0x3090) && has_reference_at(draft,0x3094),"Apply must store every relocation that stays ticked");
    need(check_project(draft,{},&f.image).empty(),"The relocations do not pass Check");
}
// Each of your pointers in _tableC and in _tableA points to the other function, so none agrees with the original and
// each is left as a number. second.obj comes first and shows the numbers for both names. Left alone, it shows none,
// so _tableA shows them again, in the review and in the new plan for a changed tick.
void numbers_of_an_object_left_alone_are_shown_again() {
    Fixture f;
    two_objects_of_one_module(f,{{0,1,dir32},{4,2,dir32}},
        tables_object({{"_f",0,0,external},{"_g",0,0,external}},{{0,3,dir32},{4,2,dir32},{8,2,dir32},{12,3,dir32}}));
    const auto before=f.compare();
    {
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(review_row(plan,"tc").value("left_as_numbers",Json::array()).size()==2 && !review_row(plan,"ta").contains("left_as_numbers"),
            "The fixture must have _tableC show the numbers first",&plan.preview());
    }
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto shown=[](const d::CreateModulePlan& checked) {
        const auto numbers=review_row(checked,"ta").value("left_as_numbers",Json::array());
        return numbers.size()==2 && numbers.at(0).at("code")=="disagrees" && numbers.at(1).at("code")=="disagrees"
            && checked.preview().at("counts").value("left_as_numbers",0)==2;
    };
    need(second_object_left_alone(plan)=="layout-rounds-exhausted","second.obj was not left alone",&plan.preview());
    need(shown(plan),"_tableA does not show its numbers again",&plan.preview());
    auto ticks=ticked_in_file(plan.preview());
    need(std::erase(ticks,proof_at(plan,"tb",0).at("id").get<std::string>())==1,"_tableB's row at +0 was not ticked",&plan.preview());
    const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,ticks,nullptr,plan.digest());
    need(shown(selected),"The new plan does not show _tableA's numbers",&selected.preview());
}
// _tableA+0 points to _tableB and module tables owns both, so the review proves that relocation and scores it in a
// scope of tables.obj's own symbols. An owned symbol's size stops at the end of its allocation, so a name after it
// that the scope leaves out changes nothing: with _next, which module other owns, right after _tableA's bytes, and
// with a type that gives _tableA a size of its own, the scope and the full mapping agree.
void owned_data_scope_agrees_with_the_full_mapping_past_its_allocation() {
    constexpr std::size_t unrelated_names = 300;
    for (const auto [next, typed] : {std::pair{false, false}, {true, false}, {false, true}, {true, true}}) {
        const auto scenario = std::string(typed ? "typed " : "") + (next ? "with _next" : "without _next");
        Fixture f;
        const auto base=f.original.base();
        f.original.put_word(0x3080,base+0x3090);
        f.original.data("ta","_tableA",0x3080);f.original.data("tb","_tableB",0x3090);
        auto& p=f.original.project;const auto section=p.sections.back().id;
        p.modules.push_back({"tables","tables","tables.obj"});
        p.contributions.push_back({"ta-bytes","tables",section,Rva{0x3080},8,SectionKind::Data,1});
        p.contributions.push_back({"tb-bytes","tables",section,Rva{0x3090},8,SectionKind::Data,1});
        f.original.symbol("ta").contribution_id="ta-bytes";f.original.symbol("tb").contribution_id="tb-bytes";
        if (next) {
            f.original.data("next","_next",0x3088);
            p.modules.push_back({"other","other","other.obj"});
            p.contributions.push_back({"next-bytes","other",section,Rva{0x3088},8,SectionKind::Data,1});
            f.original.symbol("next").contribution_id="next-bytes";
        }
        if (typed) {
            p.types.push_back({"pair-type","Pair",8,4,{}});
            f.original.symbol("ta").type_id="pair-type";
            p.toolchain="msvc6";
            derive_format_state(p);
        }
        for (std::size_t n = 0; n < unrelated_names; ++n) {
            ProjectSymbol symbol;
            symbol.id = symbol.name = "unrelated-" + std::to_string(n);
            p.symbols.push_back(std::move(symbol));
        }
        f.write("tables.obj",coff({{".data",body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}),data_flags,{{0,1,dir32}}}},
            {{"_tableA",0,1,external},{"_tableB",8,1,external}}));
        f.open();
        const auto report=f.compare();const auto model=f.view();
        const std::vector<std::string> subject{"tables.obj"};
        const auto single=d::plan_create_module(model,f.image,report.inputs,subject);
        const auto bulk=d::plan_create_module(model,f.image,report.inputs);
        need(proof_at(single,"ta",0).at("ticked")==true,(scenario+": _tableA's relocation was not ticked").c_str(),&single.preview());
        need(single.preview().at("objects")==bulk.preview().at("objects") && single.preview().at("changes")==bulk.preview().at("changes")
            && single.preview().at("counts")==bulk.preview().at("counts"),(scenario+": the scope and the full mapping disagree").c_str(),&single.preview());
        need(single.work()<unrelated_names && bulk.work()>=unrelated_names,scenario+": the fixture did not score in a scope ("+
            std::to_string(single.work())+" scoped work, "+std::to_string(bulk.work())+" full work)");
    }
}
// _tableA points to __real@3f800000, a named literal no module owns, whose 4 bytes lie in module other's bytes where
// the mapping has a relocation. A relocation to a real literal is checked against every relocation that touches the
// literal's bytes, so one object's review scores it in the full mapping and agrees with a review of every object.
void real_literal_target_scores_in_the_full_mapping() {
    constexpr std::size_t unrelated_names = 300;
    Fixture f;owned_tables(f);
    const auto base=f.original.base();
    auto& p=f.original.project;
    p.modules.push_back({"other","other","other.obj"});
    p.contributions.push_back({"other-bytes","other",p.sections.back().id,Rva{0x30a0},8,SectionKind::Data,1});
    f.original.put_word(0x30a0,base+0x1000);
    p.references.push_back({"in-literal","other-bytes",Rva{0x30a0},RelocationKind::Dir32,"f",0,Rva{0x1000},diffzilla::ReferenceState::Accepted});
    f.original.data("literal","__real@3f800000",0x30a0,4);
    f.original.put_word(0x3080,base+0x30a0);
    for (std::size_t n = 0; n < unrelated_names; ++n) {
        ProjectSymbol symbol;
        symbol.id = symbol.name = "unrelated-" + std::to_string(n);
        p.symbols.push_back(std::move(symbol));
    }
    f.write("tables.obj",tables_object({{"__real@3f800000",0,0,external},{"_g",0,0,external}},{{0,2,dir32},{4,3,dir32}}));f.open();
    const auto report=f.compare();const auto model=f.view();
    const std::vector<std::string> subject{"tables.obj"};
    const auto single=d::plan_create_module(model,f.image,report.inputs,subject);
    const auto bulk=d::plan_create_module(model,f.image,report.inputs);
    const auto row=proof_at(single,"ta",0);
    need(row.at("target")=="literal" && row.at("selectable")==true,"The relocation to the literal must be listed",&row);
    need(single.preview().at("objects")==bulk.preview().at("objects") && single.preview().at("changes")==bulk.preview().at("changes")
        && single.preview().at("counts")==bulk.preview().at("counts"),"One object's review and a review of every object disagree",&single.preview());
    need(row.at("ticked")==false && row.at("score_drops")==true,"The relocation that stops the literal's comparison must start unticked",&row);
    need(single.work()>=unrelated_names,"The relocation to the literal did not score in the full mapping");
}
// Your object's _tableA has one pointer, at +1. The Possible pointers panel lists only words aligned from the start
// of an allocation, so the note does not send the user there.
void unaligned_pointer_note_has_no_panel_sentence() {
    Fixture f;two_tables(f);f.original.put_word(0x3081,f.original.base()+0x1020);
    f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external}},{{1,2,dir32},{8,2,dir32},{12,3,dir32}}));f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta");const auto left=only_number(a);
    need(left.at("offset")==1 && left.at("code")=="disagrees" && a.at("note")=="1 pointer in _tableA is left as a number.",
        "An unaligned pointer must not point to the Possible pointers panel",&a);
}
// _tableB+4 does not agree and a struck-out relocation at +2 is within 3 bytes of it, so the panel does not list it.
// Check does not count a struck-out relocation as overlapping, so it does not block the row for +0.
void struck_out_neighbour_neither_blocks_nor_lists() {
    Fixture f;owned_tables(f,false);
    f.original.project.references.push_back({"struck","tb-bytes",Rva{0x3092},RelocationKind::Dir32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Rejected});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=proof_at(plan,"tb",0);
    need(row.at("change")=="add" && row.at("selectable")==true && row.at("ticked")==true,"A struck-out neighbour blocked the relocation",&row);
    const auto b=review_row(plan,"tb");
    need(only_number(b).at("offset")==4 && b.at("note")=="1 pointer in _tableB is left as a number.","The panel does not list a place next to a relocation",&b);
    need(d::apply_create_module(*f.editor,f.image,plan),"The relocations were not added");
    need(reference_at(f.editor->draft(),0x3090) && check_project(f.editor->draft(),{},&f.image).empty(),"The relocation next to a struck-out one fails Check");
}
// A relocation with no target that records a fixed value cannot be given a target: validation refuses an image
// target with a fixed value, so the preview would fail.
void no_target_with_a_fixed_value_cannot_be_ticked() {
    Fixture f;owned_tables(f);
    auto& p=f.original.project;p.required_features["absolute-references"]=1;p.schema_version=std::max(3u,p.schema_version);
    ProjectReference fixed{"fixed","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"",0,{},diffzilla::ReferenceState::Accepted};
    fixed.observed_absolute_value=f.original.base()+0x1010;p.references.push_back(fixed);
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=proof_at(plan,"tb",4);
    need(row.at("change")=="none" && row.at("selectable")==false && row.at("before")=="no-target" && row.at("code")=="fixed-value-record"
        && row.at("reason")=="The mapping's relocation at +4 has no target and records the fixed value 0x00401010, so Add to module does not change it.",
        "A relocation with a fixed value must not be offered",&row);
    need(d::apply_create_module(*f.editor,f.image,plan),"The other relocations were not added");
    const auto* kept=reference_at(f.editor->draft(),0x3094);
    need(f.editor->draft().references.size()==4 && kept && kept->id=="fixed" && kept->target_id.empty() && kept->observed_absolute_value,
        "The relocation with a fixed value was changed");
}
void give_target_undo_restores_the_record() {
    Fixture f;owned_tables(f);
    f.original.project.references.push_back({"open","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"",3,{},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const std::vector<StableId> one{"open"};
    need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,one)),"The target was not given");
    const auto given=*reference_at(f.editor->draft(),0x3094);
    need(given.target_id=="g" && given.addend==0 && given.observed_target==Rva{0x1010},"The record did not get its target");
    need(f.editor->undo_labels()==std::vector<std::string>{"Give 1 relocation its target in module tables"},"The undo step is wrong");
    need(f.editor->undo(),"Undo failed");
    const auto restored=*reference_at(f.editor->draft(),0x3094);
    need(restored.id=="open" && restored.target_id.empty() && restored.addend==3 && !restored.observed_target && restored.contribution_id=="tb-bytes"
        && restored.state==diffzilla::ReferenceState::Accepted && f.editor->draft().references.size()==1,"Undo did not restore the record exactly");
    need(f.editor->redo() && reference_at(f.editor->draft(),0x3094)->target_id=="g","Redo did not give the target again");
}
// Module tables owns only _tableA: _tableB is a symbol row, _tableA's pointers are relocation rows, and one tick
// list takes both kinds of ID.
void symbol_and_relocation_ticks_mix() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x1010);
    auto& p=f.original.project;p.modules.push_back({"tables","tables","tables.obj"});
    p.contributions.push_back({"ta-bytes","tables",p.sections.back().id,Rva{0x3080},8,SectionKind::Data,1});
    f.original.symbol("ta").contribution_id="ta-bytes";
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(review_row(plan,"tb").at("selectable")==true && proofs(plan,"ta").size()==2,"The fixture must offer a symbol and relocations",&plan.preview());
    const std::vector<StableId> ticks{"tb",proof_at(plan,"ta",4).at("id").get<std::string>()};
    const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,ticks);
    need(selected.preview().at("counts").at("symbols")==1 && selected.preview().at("counts").at("relocations")==3,"The mixed selection counts are wrong",&selected.preview());
    need(d::apply_create_module(*f.editor,f.image,selected),"The mixed selection was not applied");
    const auto& draft=f.editor->draft();
    need(draft.references.size()==3 && !reference_at(draft,0x3080) && reference_at(draft,0x3084) && reference_at(draft,0x3090) && reference_at(draft,0x3094)
        && !f.editor->draft().symbols.empty() && !std::ranges::find(draft.symbols,"tb",&ProjectSymbol::id)->contribution_id.empty(),"The mixed selection stored the wrong records");
    need(f.editor->undo_labels()==std::vector<std::string>{"Add 1 symbol and 1 relocation to module tables"},"The undo step is wrong");
    need(check_project(draft,{},&f.image).empty(),"The mixed selection does not pass Check");
}
void owned_comdat_data_lists_its_relocations() {
    Fixture f;owned_tables(f);
    f.write("tables.obj",coff({{".data",body({0,0,0,0,0,0,0,0}),data_flags|0x1000,{{0,1,dir32},{4,2,dir32}}}},
        {{"_tableA",0,1,external},{"_f",0,0,external},{"_g",0,0,external}}));f.open();
    const auto before=f.compare();
    need(captured(*edit_capture(before),"ta").comdat,"The fixture's table is not a COMDAT");
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto a=review_row(plan,"ta");
    need(a.at("reason")=="This module already owns this symbol." && proofs(plan,"ta").size()==2 && proof_at(plan,"ta",4).at("ticked")==true,
        "An owned COMDAT must say its module owns it and list its relocations",&a);
    need(std::ranges::none_of(plan.preview().at("objects").at(0).at("left_alone"),[](const auto& row){return row.value("symbol",std::string{})=="ta";}),
        "An owned COMDAT was left alone",&plan.preview());
    need(d::apply_create_module(*f.editor,f.image,plan) && f.editor->draft().references.size()==2,"The COMDAT's relocations were not added");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The COMDAT's relocations do not pass Check");
}
void owned_data_without_rows() {
    {
        // Uninitialized bytes have no pointer in them.
        Fixture f;owned_tables(f);
        for(auto& c:f.original.project.contributions) if(c.id=="ta-bytes") c.kind=SectionKind::Bss;
        f.write("tables.obj",tables_object());f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"ta").empty() && proofs(plan,"tb").size()==2,"Uninitialized data got relocation rows",&plan.preview());
    }
    {
        // A comparison that did not reach the end proves nothing.
        Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();
        const auto before=f.compare();captured(*edit_capture(before),"ta").complete=false;
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"ta").empty() && proofs(plan,"tb").size()==2,"An incomplete comparison got relocation rows",&plan.preview());
    }
    {
        // Your data paired with a function the module owns.
        Fixture f;owned_tables(f);f.original.symbol("tb").kind=SymbolKind::Function;
        f.write("tables.obj",tables_object());f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"tb").empty(),"Data paired with a function got relocation rows",&plan.preview());
    }
    {
        // Your code renamed _tableB to _tableX after it was paired: nothing pairs it now.
        Fixture f;owned_tables(f);f.write("tables.obj",renamed_tables());f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(proofs(plan,"ta").size()==2 && change_rows(plan,"review-relocation")==2,"A renamed table got relocation rows",&plan.preview());
    }
    {
        // Two original symbols are called _tableB: the review does not choose one.
        Fixture f;owned_tables(f);f.original.data("tb2","_tableB",0x30a0,8);
        f.write("tables.obj",tables_object());f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(change_rows(plan,"review-relocation")==2 && proofs(plan,"ta").size()==2,"A name two symbols have got relocation rows",&plan.preview());
    }
}
// _tableB+4 points to your object's own static _dup.
void owned_data_same_static_name_in_two_objects() {
    const auto object=tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_dup",16,1,static_symbol}},{{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,4,dir32}},
        body({0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x61,0,0,0}));
    {
        // The mapping has two statics called _dup, so your pointer does not agree with one of them.
        Fixture f;owned_tables(f);f.original.put_word(0x3094,f.original.base()+0x3060);f.write("tables.obj",object);f.open();
        const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto left=only_number(review_row(plan,"tb"));
        need(left.at("code")=="name-not-unique" && proofs(plan,"tb").size()==1,"Two statics of one name were offered",&left);
    }
    // One _dup, owned by module b or by no module: your static is not that one, so the pointer is a number, and
    // nothing suggests storing a relocation to it.
    for(const bool owned:{true,false}) {
        Fixture f;owned_tables(f);f.original.put_word(0x3094,f.original.base()+0x3060);
        std::erase_if(f.original.project.symbols,[](const auto& s){return s.id=="dup-2";});
        if(owned) {
            f.original.project.modules.push_back({"b","B","b.obj"});
            f.original.project.contributions.push_back({"owned","b",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});
            f.original.symbol("dup-1").contribution_id="owned";
        }
        f.write("tables.obj",object);f.open();const auto before=f.compare();
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto b=review_row(plan,"tb");const auto left=only_number(b);
        const std::string about=owned?"_dup, a static that module B owns":"_dup, a static that no module owns";
        need(proofs(plan,"tb").size()==1 && left.at("offset")==4 && left.at("code")==(owned?"static-elsewhere":"static-unowned")
            && left.at("reason")=="The pointer at +4 points to "+about+". A relocation to it "+(owned?"would":"can")+" stop Export module, so it is left as a number.",
            "A static outside the module was offered or explained wrongly",&left);
        need(b.at("note")=="1 pointer in _tableB is left as a number. It points to "+about+", and a relocation to it "+(owned?"would":"can")+" stop Export module.",
            "The note suggests storing a relocation to a static outside the module",&b);
    }
}
// The original's pointer leads to static _old, and yours to another name, or to _old with another addend. Make
// relocation stores the original's target, so nothing suggests it for a static this module does not own.
void disagreeing_pointer_to_a_static_outside_the_module() {
    const std::string advice="Make relocation";
    for(const bool owned_data:{true,false}) for(const bool owned:{true,false}) for(const bool same_name:{false,true}) {
        Fixture f;
        if(owned_data) owned_tables(f,false); else two_tables(f);
        f.original.put_word(0x3094,f.original.base()+(same_name?0x30a2:0x30a0));
        f.original.data("old","_old",0x30a0,4,SymbolBinding::Local);
        if(owned) {
            f.original.project.modules.push_back({"b","B","b.obj"});
            f.original.project.contributions.push_back({"old-bytes","b",f.original.project.sections.back().id,Rva{0x30a0},4,SectionKind::Data,1});
            f.original.symbol("old").contribution_id="old-bytes";
        }
        f.write("tables.obj",tables_object({{"_f",0,0,external},{"_g",0,0,external},{"_old",0,0,external}},
            {{0,2,dir32},{4,3,dir32},{8,2,dir32},{12,same_name?4u:3u,dir32}}));
        f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto b=review_row(plan,"tb");const auto left=only_number(b);
        const std::string about=owned?"_old, a static that module B owns":"_old, a static that no module owns";
        need(left.at("offset")==4 && left.at("code")=="disagrees" && left.at("reason")==std::string("The pointer at +4 points to ")+(same_name?"_old+2":"_old")
            +" in the original and to "+(same_name?"_old":"_g")+" in your object, so it is left as a number.","The reason lost the disagreement",&left);
        need(b.at("note")=="1 pointer in _tableB is left as a number. In the original, it points to "+about+", and a relocation to it "+(owned?"would":"can")+" stop Export module.",
            "The note suggests a relocation to the original's static",&b);
        need(plan.preview().dump().find(advice)==std::string::npos,"The review suggests Make relocation for a static outside the module",&plan.preview());
    }
    {
        // Two such pointers in one table, and one that can be stored.
        Fixture f;owned_tables(f,false);f.original.data("old","_old",0x30a0,4,SymbolBinding::Local);
        f.original.put_word(0x3080,f.original.base()+0x30a0);f.original.put_word(0x3084,f.original.base()+0x30a0);
        f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto a=review_row(plan,"ta"),b=review_row(plan,"tb");
        need(a.at("note")=="2 pointers in _tableA are left as numbers: +0, +4. In the original, the pointers at +0, +4 point to statics that this module does not own, "
            "and relocations to them can stop Export module.","The note on two such pointers is wrong",&a);
        need(b.at("note").get<std::string>().find(advice)!=std::string::npos,"An external target lost its advice",&b);
    }
    for (bool two : {false, true}) {
        // The user can untick the static after the review opens.
        Fixture f;f.original.symbol("after").binding=SymbolBinding::Local;f.original.put_word(0x3000,f.original.base()+0x3048);
        if(two) f.original.put_word(0x3004,f.original.base()+0x3048);
        Bytes data;for(const unsigned value:{4u,two?4u:0x20u,0x30u,0x40u,0x77u})data.u(value,4);
        RawSection section{".data",data,data_flags,{{0,1,dir32}}};
        if(two) section.relocations.push_back({4,1,dir32});
        f.write("values.obj",coff({section},{{"_gArr",0,1,external},{"_after",16,1,static_symbol}}));
        f.open();const auto before=f.compare();const auto g=review_row(d::plan_create_module(f.view(),f.image,before.inputs),"gArr");
        const std::string start=two?"2 pointers in _gArr are left as numbers: +0, +4. You can store the pointers at +0, +4"
                                   :"1 pointer in _gArr is left as a number. You can store it";
        need(g.at("note")==start+" later with Make relocation in the mapper's Possible pointers panel once this module has _after.",
             "The note must say when the relocation can be stored",&g);
    }
}
// Moving a COMMON symbol takes the filler along that would be left without a symbol, on either side.
void a_moved_common_symbol_takes_its_filler() {
    struct Case { const char* what; std::uint32_t late,other,start;std::uint64_t size; };
    for(const auto& c:{Case{"leading",0x3408,0x3410,0x3400,12},Case{"trailing",0x3410,0x3400,0x3410,16}}) {
        Fixture f;auto& p=f.original.project;
        testing::put32(f.original.bytes,testing::SyntheticPe::section_table+2*40+8,0x800);
        for(auto& s:p.sections) if(s.start.value==0x3000) s.end=0x3800;
        const auto section=std::ranges::find_if(p.sections,[](const auto& s){return s.start.value==0x3000;})->id;
        p.modules={{"old","Old","old.obj","modules/old.toml"},{"new","New","late.obj","modules/new.toml"}};
        p.contributions.push_back({"storage","old",section,Rva{0x3400},32,SectionKind::Bss,8,false,{},true});
        f.original.data("late","_late",c.late,4);f.original.data("other","_other",c.other,16);
        f.original.symbol("late").contribution_id="storage";f.original.symbol("other").contribution_id="storage";
        f.write("late.obj",coff({{".data",body({0,0,0,0}),data_flags,{}}},{{"_late",0,1,external}}));f.open();
        const auto captured=d::collect_create_module(f.view(),f.image,f.options).inputs;
        need(d::move_symbol_owner(*f.editor,f.image,captured,"object:late.obj","late"),"The COMMON symbol did not move");
        const auto& after=f.editor->draft();
        const auto owner=std::ranges::find(after.symbols,"late",&ProjectSymbol::id)->contribution_id;
        const auto moved=std::ranges::find(after.contributions,owner,&Contribution::id);
        need(moved->module_id=="new" && moved->common && moved->rva.value==c.start && moved->size==c.size,
            (std::string("The move left the filler behind: ")+c.what).c_str());
        for(const auto& d:check_project(after,{},&f.image)) need(d.code!="common" && d.code!="common-filler",(std::string(c.what)+": "+d.message).c_str());
    }
}
void owned_data_module_rename_between_preview_and_apply() {
    Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    f.editor->apply("Rename module",[](Project& p){p.modules.front().name="renamed";});
    need(refusal([&]{d::apply_create_module(*f.editor,f.image,plan);})=="The mapping changed. Preview Create module again.",
        "A module rename after the preview was not refused");
    need(f.editor->draft().references.empty(),"A refused preview changed the mapping");
    const auto again=f.compare();
    need(d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,again.inputs)),"A new preview did not apply");
    const auto labels=f.editor->undo_labels();
    need(std::ranges::find(labels,std::string("Add 4 relocations to module renamed"))!=labels.end(),"The new preview used the old module name");
}
void relocation_rows_explain_other_records() {
    Fixture f;owned_tables(f);auto& refs=f.original.project.references;
    refs.push_back({"addend","ta-bytes",Rva{0x3084},RelocationKind::Dir32,"g",4,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    refs.push_back({"relative","tb-bytes",Rva{0x3090},RelocationKind::Rel32,"",0,{},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();
    // The record at +4 points to _g+4 while the bytes there are _g, so the comparison of _tableA stops early and
    // nothing is proven for it. Only such a record can have your target with another addend: the capture is edited
    // to say the comparison finished, to pin the text.
    auto& table=captured(*edit_capture(before),"ta");
    need(!table.complete,"The fixture's inconsistent record no longer stops the comparison");
    table.complete=true;
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto addend=proof_at(plan,"ta",4),relative=proof_at(plan,"tb",0);
    need(addend.at("code")=="other-addend" && addend.at("before_target")=="_g+4"
        && addend.at("reason")=="The mapping's relocation at +4 points to _g+4 and your object's pointer to _g. Change relocation target… on the Symbol page changes it.",
        "Another addend was explained wrongly",&addend);
    need(relative.at("code")=="other-kind" && !relative.contains("before_target")
        && relative.at("reason")=="The mapping has another kind of relocation at +0, so Add to module does not change it.","Another kind was explained wrongly",&relative);
}
// The capture is edited so that _tableB's match before is above what the trial gives: its relocation rows start
// unticked, and the row that gives a target says both things.
void score_drop_keeps_the_give_target_reason() {
    Fixture f;owned_tables(f);
    f.original.project.references.push_back({"open","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();
    auto& table=captured(*edit_capture(before),"tb");table.score.percentages[0]=100.5;
    const auto row=proof_at(d::plan_create_module(f.view(),f.image,before.inputs),"tb",4);
    need(row.at("ticked")==false && row.at("score_drops")==true && row.at("code")=="score-lower"
        && row.at("reason")=="This symbol's match would be lower. The mapping's relocation at +4 has no target. Ticking gives it _g as its target.",
        "A lower match hid the target the row gives",&row);
}
// Every relocation row has the code that belongs to its sentence: a row that gives a target has its own code, and the
// rows of an object left alone because it changed after the preview have that object's code, as its symbol rows do.
void relocation_rows_have_the_code_of_their_sentence() {
    Fixture f;owned_tables(f);
    f.original.project.references.push_back({"open","tb-bytes",Rva{0x3094},RelocationKind::Dir32,"",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto open=proof_at(plan,"tb",4);
    need(open.at("selectable")==true && open.at("code")=="gives-target"
        && open.at("reason")=="The mapping's relocation at +4 has no target. Ticking gives it _g as its target.","A row that gives a target has no code of its own",&open);
    const auto relocations=[](const d::CreateModulePlan& p) {
        std::vector<Json> rows;
        for(const auto& object:p.preview().at("objects")) for(const auto& row:object.at("review_rows"))
            if(row.contains("relocations")) for(const auto& relocation:row.at("relocations")) rows.push_back(relocation);
        return rows;
    };
    for(const auto& row:relocations(plan))
        need(row.at("code").get<std::string>().empty()==row.at("reason").get<std::string>().empty(),"A relocation row's code and sentence disagree",&row);
    fs::last_write_time(f.objects/"tables.obj",fs::last_write_time(f.objects/"tables.obj")+std::chrono::seconds(2));
    const auto current=d::current_create_module_plan(f.view(),f.image,plan);
    const auto left=relocations(current);
    need(!left.empty(),"The object left alone lost its relocation rows",&current.preview());
    for(const auto& row:left)
        need(row.at("selectable")==false && row.at("code")=="object-changed" && row.at("reason").get<std::string>().find("changed or moved")!=std::string::npos,
            "A relocation row of a changed object has another code than its sentence",&row);
    need(review_row(current,"tb").at("code")=="object-changed","The symbol row of the changed object has another code",&current.preview());
}
// A symbol whose bytes another symbol of the same preview took first is left alone with its own code: no module owns
// those bytes yet, so the sentence does not send the user to a module.
void overlap_with_a_symbol_of_the_preview_has_its_own_code() {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();
    captured(*edit_capture(before),"ta").size=20;
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=review_row(plan,"tb");
    need(row.at("selectable")==false && row.at("code")=="overlaps-another-symbol"
        && row.at("reason").get<std::string>().ends_with("_tableB overlaps bytes offered for another symbol in this preview. Check where both symbols end and compare again."),
        "A symbol that overlaps another symbol of the preview was reported as overlapping a module",&row);
}
void overlapping_objects(Fixture& f) {
    f.original.symbol("t").size=40;
    f.write("a.obj",coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}},
                          {".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{}}},
                         {{"_g",0,1,external,function_type},{"_gArr",0,2,external}}));
    Bytes data;
    for(unsigned n=1;n<=10;++n) data.u(n,4);
    data.u(0x77,4);
    f.write("b.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external},{"_after",40,1,external}}));
}
void layout_dropped_object_releases_its_claimed_bytes() {
    Fixture f;overlapping_objects(f);
    f.open();
    const auto before=f.compare();
    auto capture=edit_capture(before);
    need(capture->objects.size()==2 && capture->objects.front().path=="a.obj","The first object must claim the bytes before the second");
    captured(*capture,"gArr").size=36;
    const std::array<std::string,1> second{"b.obj"};
    const auto alone=d::plan_create_module(f.view(),f.image,before.inputs,second);
    need(review_row(alone,"t").at("ticked")==true,"_t is not viable by itself",&alone.preview());
    const std::array<StableId,1> only_t{"t"}, only_after{"after"};
    const auto both=d::plan_create_module(f.view(),f.image,before.inputs);
    need(review_row(both,"t").at("code")=="overlaps-another-symbol","The first object did not claim _t's bytes",&both.preview());
    need(refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,both,only_t);}).find("unavailable")!=std::string::npos,
         "The old review authorized a row it did not offer");

    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto& dropped=plan.preview().at("objects").front();
    need(dropped.at("left_alone").at(0).at("code")=="layout-rounds-exhausted" && dropped.at("symbols").empty(),
         "The first object did not release all its symbols",&dropped);
    const auto row=review_row(plan,"t");
    need(row.at("selectable")==true && row.at("ticked")==true,"The second object could not claim the newly available bytes",&row);
    need(row.at("before")==100 && row.at("after")==100 && row.at("code")=="" && plan.preview().at("objects").at(1).at("left_alone").empty(),
         "The recovered row did not pass the score trial or kept its stale reason",&plan.preview());

    Observe observe;
    const auto replay=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,{},d::CreateModulePreview::Stored);
    need(replay.digest()==plan.digest(),"The retained comparison did not replay the same recovered offers");
    std::size_t trials=0;
    NativeTaskControl control;control.progress=[&](const NativeTaskProgress& step){trials+=step.phase=="create-module-score-start";};
    const auto counted=d::plan_create_module(f.view(),f.image,before.inputs,{},&control,{},d::CreateModulePreview::CountOnly);
    need(review_row(counted,"t").at("selectable")==true && trials==0,"CountOnly did not count the recovered offer without a score trial");
    need(refusal([&]{(void)d::apply_create_module(*f.editor,f.image,counted);}).find("Open the review")!=std::string::npos,
         "A count-only plan applied the recovered row");
    auto& score = captured(*capture,"t").score;
    const auto before_score = score;
    score.percentages[0] = 100.5; // Isolate the recovered row's default-selection rule from the comparison fixture.
    const auto lower = d::plan_create_module(f.view(),f.image,before.inputs);
    score = before_score;
    const auto lower_row = review_row(lower,"t");
    need(lower_row.at("selectable")==true && lower_row.at("ticked")==false && lower_row.at("code")=="score-lower",
         "A recovered row bypassed the default-score guard",&lower_row);
    const auto added=d::select_create_module_symbols(f.view(),f.image,plan,only_t,nullptr,plan.digest());
    need(review_row(added,"t").at("ticked")==true && review_row(added,"after").at("ticked")==false &&
         added.preview().at("counts").at("symbols")==1,"Changing the reviewed ticks did not replay the recovered offer",&added.preview());
    const auto unticked=d::select_create_module_symbols(f.view(),f.image,plan,only_after,nullptr,plan.digest());
    need(review_row(unticked,"t").at("ticked")==false && review_row(unticked,"after").at("ticked")==true &&
         unticked.preview().at("counts").at("symbols")==1,"Unticking the recovered row added bytes not selected",&unticked.preview());
    need(d::apply_create_module(*f.editor,f.image,added),"Applying the explicit recovered row did nothing");
    const auto installed = f.view();
    const auto installed_symbols = installed.symbols();
    const auto t = std::ranges::find(installed_symbols,"t",&ProjectSymbol::id);
    const auto after = std::ranges::find(installed_symbols,"after",&ProjectSymbol::id);
    need(!t->contribution_id.empty() && after->contribution_id.empty() && check_project(f.editor->draft(),{},&f.image).empty(),
         "The explicit recovery installed more than the chosen bytes or failed Check");
    need(f.editor->undo(),"Could not restore the mapping for the stale selection checks");

    const auto change_stamp=[&](std::string_view name) {
        const auto file=f.objects/name;
        fs::last_write_time(file,fs::last_write_time(file)+std::chrono::seconds(2));
    };
    change_stamp("a.obj");
    d::set_create_module_layout_rounds_for_testing({});
    const auto stale_default=d::current_create_module_plan(f.view(),f.image,both);
    const auto stale_row=review_row(stale_default,"t");
    need(stale_row.at("ticked")==false && stale_default.preview().at("counts").at("symbols")==1 && stale_default.digest()==both.digest(),
         "Omitting the changed first object promoted an unreviewed default or changed the review digest",&stale_default.preview());
    const auto& stale_left=stale_default.preview().at("objects").at(1).at("left_alone").at(0);
    need(stale_row.at("selectable")==false && stale_row.at("code")=="not-rechecked-after-overlap" &&
         stale_left.at("code")==stale_row.at("code") && stale_left.at("message")==stale_row.at("reason"),
         "Stale default Apply still claimed the first object's bytes",&stale_default.preview());
    unsigned matching_changes=0;
    for (const auto& change : stale_default.preview().at("changes")) {
        if (change.value("symbol",std::string{})!="t") continue;
        const auto kind=change.at("kind");
        if (kind!="review-symbol" && kind!="left-alone") continue;
        need(change.at("code")==stale_row.at("code") &&
             (kind=="review-symbol" ? change.at("reason") : change.at("message"))==stale_row.at("reason"),
             "The stale overlap also needs correcting in the change list",&change);
        ++matching_changes;
    }
    need(matching_changes==2,"The stale plan did not print both review surfaces");
    const auto stale_edited=d::select_create_module_symbols(f.view(),f.image,both,only_after,nullptr,both.digest(),true);
    need(review_row(stale_edited,"t").at("selectable")==false && stale_edited.preview().at("counts").at("symbols")==1,
         "Omitting the changed first object promoted an unreviewed edited selection",&stale_edited.preview());
    change_stamp("b.obj");
    need(!d::apply_create_module(*f.editor,f.image,plan) && observed_reads.empty(),
         "A changed recovered row wrote the mapping or the plans reread retained outputs");
}
void layout_dropped_function_does_not_claim_bytes() {
    Fixture f;
    f.original.put(0x1000,{0xeb,0x0e,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x33,0xc0,0xc3});
    f.original.function("k","_k",0x1008);
    const auto code=body({0xeb,0x0e,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x33,0xc0,0xc3});
    f.write("edge.obj",coff({{".text",code,text_flags,{}}},{{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));
    const auto ret=body({0x33,0xc0,0xc3});
    f.write("later.obj",coff({{".text",ret,text_flags,{}},{".text",ret,text_flags,{}}},
        {{"_k",0,1,external,function_type},{"_k",0,2,static_symbol,function_type}}));
    f.open();
    const auto before=f.compare();
    captured(*edit_capture(before),"f").size=16;
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(review_row(plan,"f").at("code")=="crosses-allocation" && review_row(plan,"g").at("ticked")==true,
         "The fixture did not drop just the first function",&plan.preview());
    const auto row=review_row(plan,"k");
    const auto& later=plan.preview().at("objects").at(1);
    const auto& left=later.at("left_alone").at(0);
    need(later.at("review_rows").size()==2 && later.at("left_alone").size()==2,
         "The fixture must compare both definitions with the same spelling",&later);
    const auto& unpaired=later.at("review_rows").at(1);
    need(unpaired.at("object_name")=="_k" && unpaired.at("symbol")=="" && unpaired.at("code")=="no-pair" &&
         unpaired.at("reason")==later.at("left_alone").at(1).at("message"),
         "The external definition's overlap replaced the static definition's own refusal",&later);
    need(row.at("selectable")==false && row.at("code")=="not-rechecked-after-overlap" && row.at("reason")==left.at("message") &&
         row.at("code")==left.at("code") && row.at("reason").get<std::string>().find("was not reconsidered after an overlapping symbol was left out")!=std::string::npos,
         "The later function claimed a code recovery or still reported an overlap",&plan.preview());
}
void recovery_does_not_create_an_unrecorded_code_edge() {
    Fixture f;overlapping_objects(f);
    f.original.put(0x1040,{0xe8,0,0,0,0,0xc3});
    f.original.put_word(0x1041,0x3024-0x1045);
    auto& project=f.original.project;
    project.modules.push_back({"caller","Caller","not-built.obj"});
    project.contributions.push_back({"caller-bytes","caller",project.sections.front().id,Rva{0x1040},6,SectionKind::Code});
    f.original.symbol("unknown").contribution_id="caller-bytes";
    f.original.symbol("unknown").size=6;
    f.open();
    const auto has_edge_error=[&](const Project& mapping) {
        return std::ranges::any_of(check_project(mapping,{},&f.image),[](const auto& item){return item.code=="code-rel32-edge";});
    };
    need(!has_edge_error(f.editor->draft()),"The original mapping already refuses the direct call");
    auto with_target=f.view().materialize();
    with_target.contributions.push_back({"added-target","caller",project.sections.back().id,Rva{0x3020},40,SectionKind::Data});
    std::ranges::find(with_target.symbols,"t",&ProjectSymbol::id)->contribution_id="added-target";
    need(has_edge_error(with_target),"The call into the middle of the new allocation must fail Check");
    const auto before=f.compare();
    captured(*edit_capture(before),"gArr").size=36;
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=review_row(plan,"t");
    need(row.at("selectable")==false && row.at("code")=="not-rechecked-after-overlap",
         "Recovering data silently gave an unresolved call a cross-allocation destination",&row);
    need(d::apply_create_module(*f.editor,f.image,plan) && !has_edge_error(f.editor->draft()),
         "The remaining reviewed data did not apply without the invalid edge");
}
void recovery_checks_planned_code_allocation_kind() {
    Fixture f;overlapping_objects(f);
    constexpr std::uint32_t first=0x1060, displacement=0x3024-(first+5);
    // The literal's exact bytes make both sides compare this executable storage as data.
    constexpr auto name="__real@00000000001fbfe9";
    f.original.put(first,{0xe9,0,0,0,0,0,0,0});
    f.original.put_word(first+1,displacement);
    f.original.data("jump-data",name,first,8);
    Bytes jump;
    jump.u(0xe9,1);
    jump.u(displacement,4);
    jump.u(0,3);
    f.write("c.obj",coff({{".text",jump,text_flags,{}}},{{name,0,1,external}}));
    f.open();
    const auto before=f.compare();
    auto capture=edit_capture(before);
    const auto& data=captured(*capture,"jump-data");
    const Json facts{{"function",data.code},{"storage",static_cast<int>(data.storage)},{"complete",data.complete},
        {"captured",data.captured},{"fields",data.fields.size()},{"state",data.state}};
    need(!data.code && data.storage==d::Storage::Code && data.complete && data.fields.empty(),
         "The fixture must capture real data in executable storage, with no relocation",&facts);
    captured(*capture,"gArr").size=36;
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(review_row(plan,"jump-data").at("ticked")==true,"The data definition did not survive layout and scoring",&plan.preview());
    const auto row=review_row(plan,"t");
    need(row.at("selectable")==false && row.at("code")=="not-rechecked-after-overlap",
         "The planned Code allocation did not stop recovery of its unrecorded jump target",&row);
    need(d::apply_create_module(*f.editor,f.image,plan),"The remaining reviewed rows did not apply");
    auto applied=f.view().materialize();
    const auto definition=std::ranges::find(applied.symbols,"jump-data",&ProjectSymbol::id);
    const auto allocation=std::ranges::find(applied.contributions,definition->contribution_id,&Contribution::id);
    need(allocation!=applied.contributions.end() && allocation->kind==SectionKind::Code,
         "Apply must actually create a Code allocation for the data definition");
    const auto check_edge=[&](const Project& mapping) {
        return std::ranges::any_of(check_project(mapping,{},&f.image),[](const auto& item){return item.code=="code-rel32-edge";});
    };
    need(!check_edge(applied),"Apply made an unrecorded cross-allocation jump");
    const auto module=allocation->module_id;
    applied.contributions.push_back({"unsafe-target",module,applied.sections.back().id,Rva{0x3020},40,SectionKind::Data});
    std::ranges::find(applied.symbols,"t",&ProjectSymbol::id)->contribution_id="unsafe-target";
    need(check_edge(applied),"Check must reject the unrecorded jump into the recovered target");
}
void overlap_recovery_requires_file_backing() {
    Fixture f;overlapping_objects(f);
    constexpr std::uint32_t first=0x31f8;
    testing::put32(f.original.bytes,testing::SyntheticPe::section_table+2*40+8,0x400);
    f.original.project.sections.back().end=0x3400;
    f.original.data("tail","_tail",first,8);
    Bytes data;
    for (unsigned n=0;n<8;++n) data.u(0x5a,1);
    f.write("b.obj",coff({{".data",data,data_flags,{}}},{{"_tail",0,1,external}}));
    f.open();
    need(f.image.file_offset(Rva{first},8).has_value() && !f.image.file_offset(Rva{first},16),
         "The test must cross from raw initialized bytes into the loaded zero-filled tail");
    const auto before=f.compare();
    auto capture=edit_capture(before);
    auto& tail=captured(*capture,"tail");
    need(tail.complete && tail.start.value==first,"The file-backed comparison did not make a complete row");
    tail.size=16;
    captured(*capture,"gArr").size=0x200;
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto count=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,{},d::CreateModulePreview::CountOnly);
    const auto counted=review_row(count,"tail");
    need(counted.at("selectable")==false && counted.at("code")=="not-rechecked-after-overlap",
         "CountOnly offered initialized data without full file backing",&counted);
    const auto full=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto row=review_row(full,"tail");
    need(row.at("selectable")==false && row.at("code")==counted.at("code"),"Full and CountOnly disagree about the tail",&row);
    const std::array<StableId,1> ticks{"tail"};
    need(refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,full,ticks,nullptr,full.digest());}).find("unavailable")!=std::string::npos &&
         !f.editor->can_undo(),"Edited ticks could select the unbacked data");
}
void dense_overlap_reason_work_scales() {
    const auto measure=[](unsigned count) {
        Fixture f;
        constexpr unsigned bytes=0x1000;
        f.original.bytes.resize(0x800+bytes);
        testing::put_section(f.original.bytes,2,".data",0x3000,bytes,0x800,bytes,0xc0000040);
        f.original.project=create_project(parse_pe(f.original.bytes),"Overlaps","original.exe");
        f.original.data("block","_block",0x3000,4);
        f.write("a.obj",coff({{".data",body({0x5a,0x5a,0x5a,0x5a}),data_flags,{}}},{{"_block",0,1,external}}));
        Bytes data;
        std::vector<RawSymbol> defs;
        for (unsigned n=0;n<count;++n) {
            const auto id="row-"+std::to_string(n), name="_v"+std::to_string(n);
            f.original.data(id.c_str(),name.c_str(),0x3004+4*n,4);
            f.original.put_word(0x3004+4*n,n);
            data.u(n,4);
            defs.push_back({name,4*n,1,external});
        }
        f.write("b.obj",coff({{".data",data,data_flags,{}}},defs));
        f.open();
        const auto before=f.compare();
        captured(*edit_capture(before),"block").size=4+4*count;
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,{},nullptr,{},d::CreateModulePreview::CountOnly);
        const auto& deferred=plan.preview().at("objects").at(1).at("review_rows");
        need(deferred.size()==count && std::ranges::all_of(deferred,[](const auto& row) {
            return row.at("selectable")==false && row.at("code")=="overlaps-another-symbol";
        }),"The dense fixture did not enter the deferred-overlap path",&deferred);
        need(plan.work()>=3*count,"The planner did not charge the review reason lookup per blocked row");
        return plan.work();
    };
    const auto small=measure(256), large=measure(512);
    need(large<=2*small+20,"Deferred overlap reason lookup did not scale with the number of rows");
    std::cout<<"Deferred overlap work: "<<small<<" for 256 rows, "<<large<<" for 512 rows\n";
}
void stale_edited_ticks_cannot_take_over_a_fixed_record() {
    Fixture f;
    f.original.data("a","_a",0x3080,4);
    f.original.data("b","_b",0x3090,4);
    f.original.data("proof","_proof",0x30a0,4);
    f.original.put_word(0x3080,7);
    f.original.put_word(0x3090,7);
    f.original.put_word(0x30a0,f.original.base()+0x1010);
    auto& p=f.original.project;
    p.modules.push_back({"proof-module","Proof","proof.obj"});
    p.contributions.push_back({"proof-bytes","proof-module",p.sections.back().id,Rva{0x30a0},4,SectionKind::Data});
    f.original.symbol("proof").contribution_id="proof-bytes";
    for (const auto [path,name] : {std::pair{"a.obj","_a"},std::pair{"b.obj","_b"}})
        f.write(path,coff({{".data",body({0,0,0,0}),data_flags,{{0,1,dir32}}}},{{name,0,1,external},{"_fixed",7,-1,external}}));
    f.write("proof.obj",coff({{".data",body({0,0,0,0}),data_flags,{{0,1,dir32}}}},{{"_proof",0,1,external},{"_g",0,0,external}}));
    f.open();
    const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto& objects=plan.preview().at("objects");
    const auto &first=objects.at(0), &second=objects.at(1);
    const auto& fixed=first.at("absolute_symbols").at(0);
    const auto fixed_id=fixed.at("id");
    const auto proof=proof_at(plan,"proof",0);
    need(fixed.at("absolute_value")==7 && second.at("absolute_symbols").empty() &&
         second.at("symbols").at(0).at("relocations").at(0).at("target")==fixed_id && proof.at("ticked")==true,
         "The objects must share one new fixed value while the third proves an unrelated relocation",&plan.preview());
    const auto file=f.objects/"a.obj";
    fs::last_write_time(file,fs::last_write_time(file)+std::chrono::seconds(2));
    const auto defaults=d::current_create_module_plan(f.view(),f.image,plan);
    need(review_row(defaults,"b").at("code")=="depends-on-left-alone" && defaults.preview().at("counts").at("absolute_symbols")==0 &&
         proof_at(defaults,"proof",0).at("ticked")==true,"Default Apply did not omit the dependent",&defaults.preview());
    const StableId proof_id=proof.at("id").get<std::string>();
    const std::array<StableId,2> unsafe{"b",proof_id};
    const auto refused=refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,unsafe,nullptr,plan.digest(),true);});
    need(refused.find("fixed value _fixed was reviewed from a.obj")!=std::string::npos && !f.editor->can_undo(),
         ("Changed ticks silently moved the fixed value to the other object: "+refused).c_str());
    const std::array<StableId,1> safe{proof_id};
    const auto selected=d::select_create_module_symbols(f.view(),f.image,plan,safe,nullptr,plan.digest(),true);
    need(d::apply_create_module(*f.editor,f.image,selected),"The unrelated reviewed proof did not apply on its own");
    const auto& applied=f.editor->draft();
    need(applied.references.size()==1 && applied.references.front().id==proof_id &&
         applied.references.front().target_id=="g" && std::ranges::none_of(applied.symbols,[](const auto& s){return s.absolute_value.has_value();}),
         "Editing the selection wrote a fixed record or a relocation not selected");
}
void empty_target_name_is_never_shown_empty() {
    {
        Fixture f;two_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
        auto& table=captured(*edit_capture(before),"ta");
        for(auto& field:table.fields) if(field.offset==4) {field.native_target.clear();field.target_name.clear();}
        for(auto& field:table.data_fields) if(field.offset==4) {field.your_target_id.clear();field.your_target.clear();}
        const auto left=only_number(review_row(d::plan_create_module(f.view(),f.image,before.inputs),"ta"));
        need(left.at("code")=="no-symbol" && left.at("reason")=="The pointer at +4 has no target name in your object, so it is left as a number.",
            "A pointer with no target name was explained wrongly",&left);
    }
    Fixture f;owned_tables(f);f.write("tables.obj",tables_object());f.open();const auto before=f.compare();
    for(auto& field:captured(*edit_capture(before),"ta").data_fields) if(field.offset==4) {field.your_target_id.clear();field.your_target.clear();}
    const auto row=proof_at(d::plan_create_module(f.view(),f.image,before.inputs),"ta",4);
    need(row.at("selectable")==false && row.at("code")=="no-symbol" && row.at("reason")=="Your object's pointer at +4 has no target name.",
        "A relocation row with no target name was explained wrongly",&row);
}
void count_only_preview_runs_no_score_trial() {
    Fixture f;two_tables(f);f.original.put_word(0x3094,f.original.base()+0x1010);
    auto& p=f.original.project;p.modules.push_back({"tables","tables","tables.obj"});
    p.contributions.push_back({"ta-bytes","tables",p.sections.back().id,Rva{0x3080},8,SectionKind::Data,1});
    f.original.symbol("ta").contribution_id="ta-bytes";
    f.write("tables.obj",tables_object());f.open();
    const auto before=f.compare();
    std::size_t trials=0;
    NativeTaskControl control;control.progress=[&](const NativeTaskProgress& step){trials+=step.phase=="create-module-score-start";};
    const auto full=d::plan_create_module(f.view(),f.image,before.inputs,{},&control);
    need(trials>0,"The full preview ran no score trial");trials=0;
    const auto counted=d::plan_create_module(f.view(),f.image,before.inputs,{},&control,{},d::CreateModulePreview::CountOnly);
    need(trials==0,"The count-only preview ran a score trial");
    const auto selectable=[](const d::CreateModulePlan& plan) {
        std::size_t rows=0;
        for(const auto& object:plan.preview().at("objects")) for(const auto& row:object.at("review_rows")) {
            rows+=row.at("selectable")==true;
            for(const auto& relocation:row.value("relocations",Json::array())) rows+=relocation.at("selectable")==true;
        }
        return rows;
    };
    need(selectable(counted)==selectable(full) && selectable(full)==3,"The count-only preview counts other rows",&counted.preview());
    const std::vector<StableId> ticks{"tb"};
    for(const auto& message:{refusal([&]{(void)d::select_create_module_symbols(f.view(),f.image,counted,ticks);}),
                             refusal([&]{(void)d::current_create_module_plan(f.view(),f.image,counted);}),
                             refusal([&]{(void)d::apply_create_module(*f.editor,f.image,counted);})})
        need(message=="Open the review before adding to the module.",("A count-only preview was used: "+message).c_str());
    need(f.editor->draft().references.empty() && f.editor->undo_labels().empty(),"A count-only preview changed the mapping");
}
// Two copies of one replicated group, module a's the home, adopted with one copy. Your object for a is prepared from
// the mapping, so its copy compares as the group's home, not as ordinary data.
void replicated_copies_get_no_relocation_rows() {
    diffzilla::test::TempDir temp{"create-module-replicated"};
    const auto directory=temp.path();
    const auto bytes=testing::DiffReplicaFixture::image_bytes();
    const auto image=std::make_shared<PeImage>(parse_pe(bytes));
    auto p=testing::DiffReplicaFixture::mapping(*image);
    testing::DiffReplicaFixture::group(p);
    for(auto& symbol:p.symbols) if(symbol.id=="copy-a" || symbol.id=="copy-b") symbol.name=std::string(testing::DiffReplicaFixture::linkage);
    p.diff_configuration=with_diff_build_paths(p.diff_configuration,DiffBuildPaths{{},"../objects"});
    const auto root=directory/"project",objects=directory/"objects";
    save_project_new(p,root);fs::create_directories(objects);
    {
        detail::RevisionEditor editor(load_project_snapshot(root));
        auto data=d::review_replicated_data(editor.draft(),image,"group");
        auto life=d::review_replicated_lifecycle(editor.draft(),image,data);
        auto reviewed=d::review_replicated_policy(editor.draft(),image,data,life,{ReplicatedPolicy::Single,{}});
        const auto adoption=d::prepare_replicated_policy_adoption(editor.draft(),image,reviewed,{true,true,true,true});
        need(d::apply_replicated_policy_adoption(editor,adoption,image),"The group's policy was not adopted");
        auto committed=commit_project_changes(editor.base(),editor.prepare_save("Adopt"));editor.mark_saved(committed.snapshot);
        const auto prepared=d::prepare_replicated_object(editor.draft(),image,"a");
        testing::PdbDiffFixture::write(objects/"a.obj",emit_coff(prepared.prepared().plan).bytes);
    }
    ProjectEditor editor(load_project_snapshot(root));
    d::ImageModeOptions options;options.rebuilt_root=objects;
    // Before the fix that came with this test, collecting failed here: the left-out copy's row has no object.
    const auto report=d::collect_create_module(ProjectReadView::retain(editor.retain_revision()),*image,options);
    auto capture=edit_capture(report);
    auto& copy=captured(*capture,"copy-a");
    need(copy.captured && !copy.ordinary,"A copy of an adopted group was captured as ordinary data");
    // A pointer of yours that agrees with the original, written into the capture, and a saved pair so that the two
    // copies' shared name does not decide: the copy still gets no row.
    copy.pair="reviewed-pair";
    diffzilla::detail::DataFieldEvidence field;field.agrees=true;field.your_target="Entry";field.your_target_id="entry";
    field.original_value=image->image_base()+0x1000;field.original_is_address=true;
    copy.data_fields={field};
    const auto plan=d::plan_create_module(ProjectReadView::retain(editor.retain_revision()),*image,report.inputs);
    need(change_rows(plan,"review-relocation")==0 && change_rows(plan,"left-as-number")==0,"A replicated copy got relocation rows",&plan.preview());
    copy.ordinary=true;
    const auto ordinary=d::plan_create_module(ProjectReadView::retain(editor.retain_revision()),*image,report.inputs);
    need(change_rows(ordinary,"review-relocation")==1,"The same field as ordinary data must get a row",&ordinary.preview());
}
// An emitted copy of a folded function is paired through its emission, not by its name.
void emissions_are_not_ordinary() {
    diffzilla::test::TempDir temp{"create-module-emission"};
    testing::DiffEmissionFixture fixture(temp.path());
    ProjectEditor editor(load_project_snapshot(fixture.root));
    d::ImageModeOptions options;options.rebuilt_root=fixture.package/"objects";
    const auto image=load_pe(fixture.physical.image_path);
    const auto report=d::collect_create_module(ProjectReadView::retain(editor.retain_revision()),image,options);
    std::size_t emitted=0;
    for(const auto& object:report.inputs.create_module_capture()->objects) for(const auto& symbol:object.symbols())
        if(symbol.captured && (symbol.object_name=="_A" || symbol.object_name=="_B")) {
            ++emitted;
            need(!symbol.ordinary,"An emitted copy was captured as ordinary");
        }
    need(emitted>0,"The fixture captured no emitted copy");
}
void exact_a4_layout_change(Fixture& f,const d::ImageModeReport& before) {
    const auto old=scores(before),now=scores(f.compare());auto expected=old;
    for(const auto& [key,row]:old.items())if(row.is_object() && row.contains("state")) {
        need(key=="edge.obj:_f" || key=="edge.obj:_g" || key=="safe.obj:_gArr","Unexpected row in the A4 layout case");
        const double score=key=="edge.obj:_f"?16.666666666666664:100.0;
        for(const auto* field:{"strict_percent","code_only_percent","effective_strict_percent","effective_code_only_percent"})
            need(row.at(field)==score && now.at(key).at(field)==score,"A4 changed an existing score");
    }
    need(old.at("edge.obj:_g").at("state")=="bytes-match" && !old.at("edge.obj:_g").at("extent_confirmed").get<bool>(),"A4 fixture no longer starts Borrowed");
    expected["edge.obj:_g"]["state"]="matched";expected["edge.obj:_g"]["effective_state"]="matched";
    expected["edge.obj:_g"]["extent_confirmed"]=true;
    for(const auto* key:{"overview","effective_overview","settled_overview","settled_effective_overview"}) {
        bool found=false;for(auto& segment:expected[key])if(segment.at("rva")==0x1010) {
            need(segment.at("size")==3,"A4 changed the safe function's extent");
            segment["state"]=std::string_view(key).find("effective")!=std::string_view::npos?"matching":"matched";found=true;
        }
        need(found,"A4 lost the safe function's coverage");
    }
    need(expected["summary.measured"]["bytes_match"]==1 && expected["summary.measured"]["confirmed"]==0,"A4 fixture measurement changed");
    expected["summary.measured"]["bytes_match"]=0;expected["summary.measured"]["confirmed"]=1;
    expected["summary.measured"]["functions_exact"]=1;
    expected["summary.measured"]["exact_code_bytes"]=3;
    expected["summary.measured"]["exact_code_percent"]=100.0*3/expected["summary.measured"]["code_bytes"].get<double>();
    for(const auto* key:{"summary.overview_bytes","summary.effective_overview_bytes"}) {
        const auto matched=std::string_view(key).find("effective")!=std::string_view::npos?"matching":"matched";
        expected[key]["differing"]=expected[key]["differing"].get<std::uint64_t>()-3;
        expected[key][matched]=expected[key][matched].get<std::uint64_t>()+3;
    }
    need(now==expected,"A4 changed more than the safe function's confirmation and its three coverage bytes");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The safe layout remainder does not pass Check");
}
void left_alone() {
    std::set<std::string> reasons;
    unsigned ordinal=0;
    const auto collect=[&](Fixture& f,bool layout=false) {
        f.open();const auto report=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,report.inputs);
        for(const auto& o:plan.preview().at("objects")) {
            for(const auto& row:o.at("left_alone")) {
                need(row.contains("code"),"A left-alone row has no code",&row);
                reasons.insert(row.at("code").get<std::string>());
            }
            // Each review row carries the code of its sentence; a row left alone has its left-alone row's code.
            for(const auto& row:o.at("review_rows")) {
                need(row.contains("code") && row.at("code").is_string(),"A review row has no code",&row);
                need(row.at("code").get<std::string>().empty()==row.at("reason").get<std::string>().empty(),"A review row's code and sentence disagree",&row);
                if(row.contains("relocations")) for(const auto& relocation:row.at("relocations"))
                    need(relocation.contains("code") && relocation.at("code").get<std::string>().empty()==relocation.at("reason").get<std::string>().empty(),
                        "A relocation row's code and sentence disagree",&relocation);
                const auto name=row.at("object_name").get<std::string>();
                const Json* left=nullptr;
                for(const auto& l:o.at("left_alone")) if(!left && l.value("name",std::string{})==name) left=&l;
                if(row.at("selectable")==false && left)
                    need(row.at("code")==left->at("code") && row.at("reason")==left->at("message"),"A review row differs from its left-alone row",&row);
            }
        }
        d::apply_create_module(*f.editor,f.image,plan);
        if(layout)exact_a4_layout_change(f,report);else equal_scores(f,report,"left_alone-"+std::to_string(ordinal),true);
        ++ordinal;
    };
    {Fixture f;f.write();collect(f);}
    {Fixture f;f.write("shared.obj",coff({{".data",body({0,0,0,0}),data_flags|0x1000,{}}},{{"_gArr",0,1,external}}));collect(f);}
    {Fixture f;f.write("kind.obj",coff({{".data",body({0,0,0,0}),data_flags,{}}},{{"_f",0,1,external}}));collect(f);}
    {Fixture f;f.original.project.modules.push_back({"block","Block","block.obj"});
        f.original.project.contributions.push_back({"block-bytes","block",f.original.project.sections.back().id,Rva{0x3020},16,SectionKind::Data});
        f.write();collect(f);}
    {Fixture f;auto section=f.original.project.sections.front();section.id="overlapping-section";f.original.project.sections.push_back(section);f.write();collect(f);}
    {Fixture f;f.write("unfinished.obj",coff({{".text",body({0x0f}),text_flags,{}}},{{"_f",0,1,external,function_type}}));collect(f);}
    {Fixture f;std::vector<std::byte> archive;for(char c:std::string_view("!<arch>\n"))archive.push_back(std::byte(c));
        testing::archive_append(archive,"member.obj/",your_object(false));f.write("input.lib",archive);collect(f);}
    {Fixture f;f.original.put(0x1000,{0xeb,0x0e});f.image=parse_pe(f.original.bytes);
        auto text=body({0xeb,0x0e,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x33,0xc0,0xc3});
        f.write("edge.obj",coff({{".text",text,text_flags,{}}},{{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));collect(f,true);}
    for(const auto* expected:{"comdat","name-not-unique","kind-differs","overlaps-allocation","section-unclear","discovery-limited","library-member","crosses-allocation"}) {
        if(!reasons.contains(expected)) {
            std::cerr<<"Missing reason "<<expected<<"; found";
            for(const auto& reason:reasons) std::cerr<<' '<<reason;
            std::cerr<<'\n';
        }
        need(reasons.contains(expected),"A required left-alone reason was not covered");
    }
}

void exhausted_layout_rounds_leave_only_the_object_alone() {
    Fixture f;f.write();f.write("safe.obj",coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}}));f.open();
    const auto before=f.compare();
    struct Reset {~Reset(){d::set_create_module_layout_rounds_for_testing({});}} reset;
    d::set_create_module_layout_rounds_for_testing(0);
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto& objects=plan.preview().at("objects");
    const auto failed=std::ranges::find_if(objects,[](const auto& row){return row.at("object").template get<std::string>().find("yours.obj")!=std::string::npos;});
    need(failed!=objects.end() && failed->at("symbols").empty() && failed->at("module").at("id")=="","An exhausted planner partly created its object");
    need(failed->at("left_alone").at(0).at("code")=="layout-rounds-exhausted" && plan.preview().at("counts").at("modules")==1,"An exhausted object stopped the unrelated object");
}
void layout_hazard_drops_only_the_flagged_function() {
    Fixture f;f.original.put(0x1000,{0xeb,0x0e});
    const auto text=body({0xeb,0x0e,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x33,0xc0,0xc3});
    f.write("edge.obj",coff({{".text",text,text_flags,{}}},{{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));
    f.write("safe.obj",coff({{".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{}}},{{"_gArr",0,1,external}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    const auto edge=std::ranges::find_if(plan.preview().at("objects"),[](const auto& row){return row.at("object").template get<std::string>().find("edge.obj")!=std::string::npos;});
    need(edge!=plan.preview().at("objects").end(),"The layout object disappeared from the preview");
    need(edge->at("symbols").size()==1 && edge->at("symbols").at(0).at("name")=="_g" && edge->at("module").at("id")!="","A layout hazard dropped an unflagged function");
    const auto& row=edge->at("left_alone").at(0);
    need(row.at("reason")==row.at("message") && row.at("message").get<std::string>().find("edge.obj: _f")!=std::string::npos,"The layout refusal lost its object, symbol or reason");
    need(plan.preview().at("counts").at("modules")==2 && plan.preview().at("counts").at("symbols")==2,"A layout failure stopped an unrelated object");
    const auto reject_ticks = [&](const auto& ticks, std::string_view reason) {
        try {
            const auto selected = d::select_create_module_symbols(f.view(), f.image, plan, ticks);
            d::apply_create_module(*f.editor, f.image, selected);
            need(false, "Invalid ticks were applied");
        } catch (const ValidationError& error) {
            need(std::string_view(error.what()).find(reason) != std::string_view::npos, "The refusal did not explain the invalid tick");
        }
        need(!f.editor->can_undo() && f.editor->draft().modules.empty(), "Invalid ticks changed the mapping");
    };
    reject_ticks(std::array<StableId, 1>{"f"}, "unavailable");
    reject_ticks(std::array<StableId, 2>{"g", "g"}, "only once");
    d::apply_create_module(*f.editor,f.image,plan);exact_a4_layout_change(f,before);const auto after=scores(f.compare());
    const auto old=scores(before);
    for(const auto& [key,expected]:std::map<std::string,double>{{"edge.obj:_f",16.666666666666664},{"edge.obj:_g",100.0},{"safe.obj:_gArr",100.0}})
        for(const auto* score:{"strict_percent","code_only_percent","effective_strict_percent","effective_code_only_percent"})
            need(old.at(key).at(score)==expected && after.at(key).at(score)==expected,"Dropping a layout hazard changed an unaffected score");
    need(old.at("edge.obj:_f")==after.at("edge.obj:_f"),"The left-alone function changed");
    need(old.at("edge.obj:_g").at("state")=="bytes-match" && !old.at("edge.obj:_g").at("extent_confirmed").get<bool>()
        && after.at("edge.obj:_g").at("state")=="matched" && after.at("edge.obj:_g").at("extent_confirmed").get<bool>(),"The safe function did not become Exact");
    need(std::ranges::find(f.editor->draft().symbols,"f",&ProjectSymbol::id)->contribution_id.empty()
        && !std::ranges::find(f.editor->draft().symbols,"g",&ProjectSymbol::id)->contribution_id.empty(),"A4 did not leave precisely the flagged function alone");
    need(check_project(f.editor->draft(),{},&f.image).empty(),"The remaining symbols do not pass check");
}

void retained_refresh_reports_an_object_outside_the_folder()
{
    Fixture f;
    f.open();
    f.write();
    const auto before = f.compare();
    const auto outside = f.temp.path() / "extra.obj";
    testing::PdbDiffFixture::write(outside, your_object());
    f.editor->apply("Set object path", [&](Project& project) {
        project.modules.push_back({"extra", "Extra", "extra.obj", "modules/extra.toml"});
        project.diff_configuration = with_diff_build_paths(project.diff_configuration,
            DiffBuildPaths{{}, "../objects", "extra", outside.generic_string()}, DiffSettingsFile::ThisMachine);
    });
    f.options.previous_inputs = before.inputs;
    f.options.rebind_retained = true;
    const auto report = Json::parse(f.compare().json);
    need(report.dump().find("extra.obj has not been compared. Refresh to compare it.") != std::string::npos,
         "The mapping-only refresh did not report the missing comparison");
    need(std::ranges::none_of(report.at("inputs"), [](const auto& row) {
        return row.at("path").template get<std::string>().ends_with("extra.obj");
    }), "The mapping-only refresh opened a new compiler output");
}

void fallthrough_with_an_unticked_successor_leaves_other_objects_available()
{
    Fixture f;
    f.original.put(0x1000, {0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40});
    f.original.symbol("f").size = 16;
    f.original.symbol("g").size = 3;
    auto text = body({0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x31,0xc9,0xc3});
    f.write("fallthrough.obj", coff({{".text", std::move(text), text_flags, {}}},
                                     {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type}}));
    f.write("unrelated.obj", coff({{".data", body({0x77,0,0,0}), data_flags, {}}}, {{"_after",0,1,external}}));
    f.open();
    const auto compared = f.compare();
    auto captured = std::const_pointer_cast<d::CreateModuleCapture>(compared.inputs.create_module_capture());
    const auto symbols = fixture_symbols(captured->objects.at(0));
    const auto successor = std::ranges::find(symbols, StableId("g"), &d::CreateModuleSymbol::symbol);
    need(successor != symbols.end(), "The comparison lost the fall-through target");
    successor->score.percentages[0] = 100;
    const auto review = d::plan_create_module(f.view(), f.image, compared.inputs);
    const auto& objects = review.preview().at("objects");
    need(objects.size() == 2 && objects.at(1).at("review_rows").at(0).at("ticked") == true,
         "The layout prevented review of the unrelated object");
    const auto& rows = objects.at(0).at("review_rows");
    need(rows.at(0).at("reason").get<std::string>().find("only be added together with _g") != std::string::npos &&
         rows.at(0).at("selectable") == true && rows.at(0).at("ticked") == false &&
         rows.at(1).at("selectable") == true && rows.at(1).at("ticked") == false,
         "The preview did not explain the fall-through or leave the lower successor unticked");
    const std::array<StableId, 1> alone{"f"};
    try {
        d::apply_create_module(*f.editor, f.image, d::select_create_module_symbols(f.view(), f.image, review, alone));
        need(false, "A predecessor was added without its successor");
    } catch (const ValidationError& error) {
        const std::string_view message = error.what();
        need(message.find("fallthrough.obj: _f can only be added together with _g") != message.npos,
             "The explicit layout check did not explain the refused row");
    }
    need(f.editor->draft().modules.empty() && !f.editor->can_undo(), "A refused selection altered the mapping");
    const std::array<StableId, 2> together{"f", "g"};
    const auto selected = d::select_create_module_symbols(f.view(), f.image, review, together);
    need(d::apply_create_module(*f.editor, f.image, selected), "The adjacent functions did not apply together");
    const auto& updated = f.editor->draft();
    const auto first = std::ranges::find(updated.symbols, StableId("f"), &ProjectSymbol::id);
    const auto next = std::ranges::find(updated.symbols, StableId("g"), &ProjectSymbol::id);
    need(updated.contributions.size() == 1 && first->contribution_id == updated.contributions[0].id &&
         next->contribution_id == first->contribution_id && updated.contributions[0].size == 19,
         "A fall-through was left between separate allocations");
    need(check_project(updated, {}, &f.image).empty(), "The merged allocation failed Check");
    const auto refreshed = Json::parse(f.compare().json);
    const auto& compared_rows = refreshed.at("symbols");
    for (const auto* id : {"f", "g"}) {
        const auto row = std::ranges::find_if(compared_rows, [&](const auto& item) {
            return item.at("input") == "fallthrough.obj" && item.at("symbol_id") == id;
        });
        need(row != compared_rows.end() && row->value("analysis_complete", false) &&
             row->value("extent_confirmed", false), "The fresh comparison lost a function or its extent in the merged allocation");
    }
}

void fallthrough_into_unavailable_successor()
{
    Fixture f;
    Bytes bytes;
    bytes.resize(33, std::byte{0x40});
    bytes[16] = std::byte{0xeb};
    bytes[17] = std::byte{0x0e};
    bytes[32] = std::byte{0xc3};
    for (unsigned n = 0; n < 16; ++n) f.original.put(0x1000 + n, {0x40});
    f.original.put(0x1010, {0xeb, 0x0e});
    f.original.put(0x1020, {0xc3});
    f.original.symbol("f").size = 16;
    f.original.symbol("g").size = 2;
    f.original.symbol("h").size = 1;
    f.write("chain.obj", coff({{".text", bytes, text_flags, {}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type},{"_h",32,1,external,function_type}}));
    f.open();
    const auto before = f.compare();
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs);
    const auto& rows = plan.preview().at("objects").at(0).at("review_rows");
    need(rows.at(0).at("selectable") == false && rows.at(0).at("ticked") == false &&
        rows.at(0).at("reason").get<std::string>().find("_g, which cannot be selected") != std::string::npos,
        "The predecessor must explain why it cannot be selected: " + rows.dump());
    need(rows.at(1).at("selectable") == false && rows.at(1).at("code") == "crosses-allocation" &&
        rows.at(1).at("reason").get<std::string>().find("runs into bytes the mapping gives to another symbol") != std::string::npos &&
        rows.at(2).at("ticked") == true, "The successor must have its own layout reason and leave the independent row selectable: " + rows.dump());
}

void fallthrough_chain_into_unavailable_successor()
{
    Fixture f;
    Bytes bytes;
    bytes.resize(49, std::byte{0x40});
    bytes[32] = std::byte{0xeb};
    bytes[33] = std::byte{0x0e};
    bytes[48] = std::byte{0xc3};
    for (unsigned n = 0; n < 32; ++n) f.original.put(0x1000 + n, {0x40});
    f.original.put(0x1020, {0xeb, 0x0e});
    f.original.put(0x1030, {0xc3});
    f.original.symbol("f").size = 16;
    f.original.symbol("g").size = 16;
    f.original.symbol("h").size = 2;
    f.original.function("i", "_i", 0x1030, 1);
    f.write("chain.obj", coff({{".text", bytes, text_flags, {}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type},
         {"_h",32,1,external,function_type},{"_i",48,1,external,function_type}}));
    f.open();
    const auto before = f.compare();
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs);
    const auto& rows = plan.preview().at("objects").at(0).at("review_rows");
    for (const auto& [name, code, reason] : {std::tuple{"f", "falls-through-unavailable", "_g, which cannot be selected"},
            std::tuple{"g", "falls-through-unavailable", "_h, which cannot be selected"},
            std::tuple{"h", "crosses-allocation", "runs into bytes the mapping gives to another symbol"}}) {
        const auto row = std::ranges::find_if(rows, [&](const auto& item) { return item.at("symbol") == name; });
        need(row != rows.end() && row->at("selectable") == false && row->at("ticked") == false &&
            row->at("code") == code && row->at("reason").get<std::string>().find(reason) != std::string::npos,
            std::string(name) + " did not have its own reason: " + rows.dump());
    }
    need(rows.at(3).at("symbol") == "i" && rows.at(3).at("ticked") == true,
        "The unrelated function was disabled: " + rows.dump());
}

void scoped_trial_validation_retries_full_context()
{
    Fixture f;
    f.write("subject.obj", coff({{".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0,0x77,0,0,0}),data_flags,{}}},
        {{"_gArr",0,1,external},{"_after",16,1,external}}));
    std::erase_if(f.original.project.symbols, [](const auto& row) { return row.name == "_dup"; });
    for (std::size_t n = 0; n < 300; ++n) {
        ProjectSymbol symbol;
        symbol.id = symbol.name = "unrelated-" + std::to_string(n);
        f.original.project.symbols.push_back(std::move(symbol));
    }
    f.open();
    const auto report = f.compare();
    const auto model = f.view();
    const std::vector<std::string> subject{"subject.obj"};
    const auto narrowed = d::plan_create_module(model, f.image, report.inputs, subject);
    const auto full = d::plan_create_module(model, f.image, report.inputs);
    need(narrowed.work() < 300 && full.work() >= 300, "The fixture did not use two different scoring contexts: " +
        std::to_string(narrowed.work()) + " narrowed, " + std::to_string(full.work()) + " full");
    int trials = 0;
    bool failed = false;
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "create-module-score-start") ++trials;
        // The first structure check after scoring starts validates the installed trial.
        if (trials == 1 && progress.phase == "check-structure" && progress.completed == 0) {
            failed = true;
            throw ValidationError("Synthetic trial validation failure");
        }
    };
    const auto retry = d::plan_create_module(model, f.image, report.inputs, subject, &control);
    need(failed && trials >= 2 && retry.work() >= 300, "The installed trial did not retry on the full context");
    need(retry.preview() == narrowed.preview(), "The retry changed the preview");
}

void scoped_trial_keeps_scoring_preferences()
{
    const auto full = parse_diff_configuration({{"diff.toml", R"toml(
rebuilt_root = "../objects"
source_root = "../source"
padding = "objdiff"
[criteria]
name = false
mapped_address = true
data_value = true
addend = false
storage = false
type = false
relax_externals = false
[units.other]
object_path = "other.obj"
[units.subject]
source_path = "subject.cpp"
)toml"}}, R"toml(
[units.subject]
object_path = "subject.obj"
complete = true
type_pdb_path = "subject.pdb"
[masks]
enabled = true
confirmation_bytes = 128
[masks.rules]
checksum = true
)toml");
    const std::array<StableId, 1> keys{"subject"};
    const auto scoped = detail::scoped_scoring_settings(full, {}, keys, nullptr);
    need(full.problems().empty() && scoped.problems().empty(), "The fixture or projection has invalid settings");
    const auto& p = scoped.preferences();
    need(!p.name && p.mapped_address && p.data_value && !p.addend && !p.storage &&
         !p.type && !p.relax_externals && p.padding == "objdiff", "The narrowed copy lost a scoring preference");
    need(scoped.rebuilt_root() == "../objects" && scoped.source_root() == "../source",
         "The narrowed copy lost a project path");
    need(scoped.mask_policy() == full.mask_policy() && scoped.mask_rules() == full.mask_rules(),
         "The narrowed copy lost configured masking behavior");
    need(scoped.units().size() == 1 && scoped.units().contains("subject"), "The narrowed copy retained the wrong units");
    const auto& unit = scoped.units().at("subject");
    need(unit.object_path == "subject.obj" && unit.source_path == "subject.cpp" &&
         unit.complete && unit.type_pdb_path == "subject.pdb", "The narrowed copy lost the subject's unit settings");
}

// An object with only relocations to prove scores them in the full mapping, with the 300 unrelated names, and both
// reviews agree with a review of every object. Pointers to functions no module owns can lie in another module's bytes.
// Pointers between the module's own tables are read in the original by the nearest name, with no relocation in the
// mapping, and a scope with fewer names could read them differently.
void proven_relocations_score_in_the_full_mapping()
{
    constexpr std::size_t unrelated_names = 300;
    for (const std::string scenario : {"agreeing", "not agreeing", "unowned targets"}) {
        Fixture f;
        const bool own_targets = scenario != "unowned targets";
        owned_tables(f, scenario != "not agreeing");
        if (own_targets) {
            // The tables point at each other; _tableB+4 points to _tableA in the original when they do not agree.
            const auto base = f.original.base();
            f.original.put_word(0x3080, base + 0x3090);f.original.put_word(0x3084, base + 0x3080);
            f.original.put_word(0x3090, base + 0x3080);f.original.put_word(0x3094, base + (scenario == "agreeing" ? 0x3090 : 0x3080));
        }
        for (std::size_t n = 0; n < unrelated_names; ++n) {
            ProjectSymbol symbol;
            symbol.id = symbol.name = "unrelated-" + std::to_string(n);
            f.original.project.symbols.push_back(std::move(symbol));
        }
        f.write("tables.obj",own_targets ? tables_object({},{{0,1,dir32},{4,0,dir32},{8,0,dir32},{12,1,dir32}}) : tables_object());f.open();
        const auto report=f.compare();const auto model=f.view();
        const std::vector<std::string> subject{"tables.obj"};
        const auto single=d::plan_create_module(model,f.image,report.inputs,subject);
        const auto bulk=d::plan_create_module(model,f.image,report.inputs);
        need(single.preview().at("objects")==bulk.preview().at("objects") && single.preview().at("changes")==bulk.preview().at("changes")
            && single.preview().at("counts")==bulk.preview().at("counts"),(scenario+" tables changed between the scoped and the full trial").c_str(),&single.preview());
        need(proofs(single,"ta").size()==2 && !proofs(single,"tb").empty(),(scenario+" tables did not list their relocations").c_str(),&single.preview());
        need(proof_at(single,"ta",0).at("ticked")==true,(scenario+" tables did not tick their relocations").c_str(),&single.preview());
        need(single.work()>=unrelated_names && bulk.work()>=unrelated_names,scenario+" tables did not score in the full mapping ("+
            std::to_string(single.work())+" scoped work, "+std::to_string(bulk.work())+" full work)");
    }
}
void scoped_preview_matches_full_context()
{
    constexpr std::size_t unrelated_names = 300;
    const std::vector<std::string> subject{"subject.obj"};
    const auto compare = [&](Fixture& fixture, std::string_view scenario, bool fast) {
        const auto report = fixture.compare();
        const auto model = fixture.view();
        const auto single = d::plan_create_module(model, fixture.image, report.inputs, subject);
        const auto bulk = d::plan_create_module(model, fixture.image, report.inputs);
        const auto& one = single.preview().at("objects").at(0);
        const auto& objects = bulk.preview().at("objects");
        const auto same = std::ranges::find_if(objects, [&](const Json& object) { return object.at("key") == one.at("key"); });
        need(same != objects.end() && *same == one, std::string(scenario) + " changed the preview rows between one object and full context");
        if (objects.size() == 1)
            need(single.preview().at("changes") == bulk.preview().at("changes"), std::string(scenario) + " changed the proposed edits");
        need(!one.at("symbols").empty(), std::string(scenario) + " did not exercise a score trial");
        need((single.work() < unrelated_names) == fast && bulk.work() >= unrelated_names,
            std::string(scenario) + " did not exercise the expected scoped or full scoring context (" +
                std::to_string(single.work()) + " scoped work, " + std::to_string(bulk.work()) + " full work)");
    };
    const auto ballast = [](Fixture& fixture) {
        for (std::size_t n = 0; n < unrelated_names; ++n) {
            ProjectSymbol symbol;
            symbol.id = symbol.name = "unrelated-" + std::to_string(n);
            fixture.original.project.symbols.push_back(std::move(symbol));
        }
    };
    const auto subject_data = [](std::string name) {
        return coff({{".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0,0x77,0,0,0}),data_flags,{}}},
            {{std::move(name),0,1,external},{"_after",16,1,external}});
    };
    const auto allocate = [](Fixture& fixture, std::string_view symbol, std::uint32_t start, std::size_t size, SectionKind kind) {
        auto& project = fixture.original.project;
        const auto section = std::ranges::find_if(project.sections, [&](const auto& row) {
            return row.start.value <= start && start < row.end;
        });
        project.modules.push_back({"foreign","Other object","other.obj"});
        project.contributions.push_back({"foreign-owner","foreign",section->id,Rva{start},size,kind,1});
        if (!symbol.empty()) fixture.original.symbol(symbol).contribution_id = "foreign-owner";
    };
    for (const auto scenario : {"ordinary", "owner elsewhere", "other COMDAT", "predecessor allocation",
            "owned next name", "non-unique next name", "duplicate name", "outside field target",
            "unnamed allocation", "aliases", "saved pair", "type and unit"}) {
        Fixture f;
        ballast(f);
        const std::string_view label(scenario);
        auto bytes = subject_data(label == "saved pair" ? "_array" : "_gArr");
        auto& project = f.original.project;
        // Each case supplies its own name or ownership conflict.
        std::erase_if(project.symbols, [](const auto& row) { return row.name == "_dup"; });
        if (label == "ordinary") {
            project.extra_tables.push_back({"sources.csv", {"id","label","sha256","records"},
                {{"names-source","Names",sha256("synthetic names"),"2"}}});
            f.original.symbol("gArr").provenance = "names-source:1";
            f.original.symbol("t").provenance = "names-source:2";
        }
        if (label == "owner elsewhere") allocate(f, "gArr", 0x3000, 16, SectionKind::Data);
        if (label == "other COMDAT")
            f.write("z-comdat.obj", coff({{".data",body({0,0,0,0}),data_flags|0x1000,{}}}, {{"_gArr",0,1,external}}));
        if (label == "predecessor allocation") {
            f.original.put(0x1000, {0xc3});
            f.original.symbol("f").size = 16;
            f.original.symbol("g").size = 3;
            allocate(f, "f", 0x1000, 16, SectionKind::Code);
            bytes = coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}}}, {{"_g",0,1,external,function_type}});
        }
        if (label == "owned next name") {
            f.original.symbol("t").size = 4;
            allocate(f, "t", 0x3020, 4, SectionKind::Data);
        }
        if (label == "non-unique next name") f.original.data("extra-t", "_t", 0x3050, 4);
        if (label == "duplicate name") f.original.data("extra-array", "_gArr", 0x3050, 4);
        if (label == "outside field target") {
            f.original.put_word(0x3000, f.original.base() + 0x3020);
            bytes = coff({{".data",body({0,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0}),data_flags,{{0,1,dir32}}}},
                {{"_gArr",0,1,external},{"_t",0,0,external}});
        }
        if (label == "unnamed allocation") allocate(f, {}, 0x3014, 4, SectionKind::Data);
        if (label == "aliases") {
            project.extra_tables.push_back({"sources.csv", {"id","label","sha256","records"},
                {{"alias-source","Names",sha256("synthetic names"),"1"}}});
            project.extra_tables.push_back({"aliases/scoped.csv", {"id","symbol","name","source","record"},
                {{"old-array-name","gArr","_oldArray","alias-source","1"}}});
        }
        if (label == "saved pair")
            project.diff_configuration = with_diff_pair(project.diff_configuration, "object:subject.obj", "gArr", "_array");
        if (label == "type and unit") {
            project.types.push_back({"array-type", "Array", 16, 4, {}});
            f.original.symbol("gArr").type_id = "array-type";
            project.toolchain = "msvc6";
            project.modules.push_back({"subject-module", "Subject", "subject.obj"});
            project.comparison_units.push_back({"subject-unit","subject-module","Subject unit","subject.obj"});
            project.diff_configuration = with_diff_unit_complete(project.diff_configuration, "subject-unit", true);
            derive_format_state(project);
        }
        f.write(subject.front(), std::move(bytes));
        f.open();
        compare(f, label, label == "ordinary" || label == "saved pair" || label == "type and unit");
    }
    Fixture prior;
    ballast(prior);
    prior.write(subject.front(), coff({{".data",body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0,1,0,0,0}),data_flags,{}}},
        {{"_gArr",0,1,external},{"_t",16,1,external}}));
    prior.open();
    const auto previous = prior.compare();
    const auto add_t = d::plan_create_module(prior.view(), prior.image, previous.inputs, subject, nullptr, "t");
    need(d::apply_create_module(*prior.editor, prior.image, add_t) &&
        prior.editor->draft().contributions.front().provenance.ends_with(":size-from-object"),
        "The earlier Create module allocation must depend on its evidence");
    compare(prior, "earlier Create module evidence", true);
}

void neighbouring_fallthrough(bool many_calls, bool hazard)
{
    Fixture f;
    std::erase_if(f.original.project.symbols, [](const auto& symbol) { return symbol.kind == SymbolKind::Function; });
    const auto first = 0x1000u;
    const auto length = many_calls ? 320u : 16u;
    const auto next = first + length;
    const auto code = std::ranges::find_if(f.original.project.sections,
        [&](const auto& section) { return section.start.value <= first && section.end > next; });
    need(code != f.original.project.sections.end(), "Fixture has no code section");
    f.original.project.modules.push_back({"earlier", "Earlier", "earlier.obj"});
    f.original.project.contributions.push_back({"first-code", "earlier", code->id, Rva{first}, length, SectionKind::Code, 1});
    f.original.function("first", "_first", first, length);
    f.original.symbol("first").contribution_id = "first-code";
    f.original.function("next", "_next", next, 1);
    for (unsigned n = 0; n < length; ++n) f.original.put(first + n, {0x90});
    if (many_calls) {
        const auto target = next + 16;
        f.original.project.contributions.push_back({"target-code", "earlier", code->id, Rva{target}, 1, SectionKind::Code, 1});
        f.original.function("target", "_target", target, 1);
        f.original.symbol("target").contribution_id = "target-code";
        f.original.put(target, {0xc3});
        for (unsigned n = 0; n < 64; ++n) {
            const auto at = first + 5 * n;
            f.original.put(at, {0xe8});
            f.original.put_word(at + 1, target - at - 5);
        }
    }
    if (!hazard) f.original.put(first + length - (many_calls ? 5 : 1), {0xc3});
    f.original.put(next, {0xc3});
    f.write("next.obj", coff({{".text", body({0xc3}), text_flags, {}}},
                             {{"_next", 0, 1, external, function_type}}));
    f.write("safe.obj", coff({{".data", body({0x77,0,0,0}), data_flags, {}}}, {{"_after",0,1,external}}));
    f.open();
    const auto before = f.compare();
    const auto plan = d::plan_create_module(f.view(), f.image, before.inputs);
    need(plan.preview().at("counts").at("symbols") == (hazard ? 1 : 2), "The neighbouring fallthrough changed the safe selection");
    if (hazard)
        need(plan.preview().dump().find("falls through") != std::string::npos, "The boundary reason did not explain fallthrough");
    need(d::apply_create_module(*f.editor, f.image, plan), "The unrelated object did not apply");
    need(f.editor->undo(), "The reviewed objects did not undo together");
}

void create_module_save_undo_save_redo()
{
    Fixture f; f.write(); f.open();
    const auto base = f.editor->base();
    const auto original = base.project().digest;
    const auto plan = d::plan_create_module(f.view(), f.image, f.compare().inputs);
    const auto save = [&] {
        const auto changes = f.editor->prepare_save("Save reviewed mapping");
        auto result = commit_project_changes(f.editor->base(), changes);
        const auto digest = result.snapshot.project().digest;
        f.editor->mark_saved(std::move(result.snapshot));
        return digest;
    };
    need(d::apply_create_module(*f.editor, f.image, plan), "The reviewed mapping did not apply");
    const auto after = save();
    need(after != original && load_project_snapshot(f.root).project().digest == after, "Save lost the review");
    need(f.editor->undo(), "Create module did not leave an undo step");
    if (save() != original) {
        const auto& now = f.editor->base().project().files;
        for (const auto& [path, bytes] : base.project().files)
            if (!now.contains(path) || now.at(path) != bytes) std::cerr << "Changed or removed: " << path << '\n';
        for (const auto& [path, bytes] : now)
            if (!base.project().files.contains(path)) std::cerr << "Added: " << path << '\n';
        need(false, "Saving after Undo did not restore the original digest");
    }
    need(f.editor->redo() && save() == after, "Saving after Redo did not restore the reviewed digest");
}

void promotion_oracle() {
    Fixture f;f.write();f.open();const auto report=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,report.inputs);
    ProjectEditor promoted(f.editor->base());
    promoted.apply("Add module",[](Project& p){p.modules.push_back({"oracle","Oracle","yours.obj"});});
    const auto& expected=plan.preview().at("objects").at(0).at("symbols");
    for(const auto* symbol:{"f","g","h"}) {
        const auto& original=*std::ranges::find(promoted.draft().symbols,symbol,&ProjectSymbol::id);
        const auto& row=*std::ranges::find_if(expected,[&](const auto& r){return r.at("symbol")==symbol;});
        ReviewedFunctionDefinition review;review.proposal=discover_function(promoted.draft(),f.image,*original.rva);
        review.definition.start=*original.rva;review.definition.end=row.at("end").get<std::uint64_t>();
        review.definition.module_id="oracle";review.definition.section_id=row.at("section").get<std::string>();review.definition.name=original.name;
        review.existing_symbol_id=symbol;review.review_uncertainty=true;
        const auto added=promote_function_proposal(promoted,f.image,review);
        const auto& allocation=*std::ranges::find(promoted.draft().contributions,added.contribution_id,&Contribution::id);
        need(allocation.rva.value==row.at("start") && allocation.size==row.at("end").get<std::uint64_t>()-row.at("start").get<std::uint64_t>(),"Create module differs from reviewed promotion geometry");
    }
    d::apply_create_module(*f.editor,f.image,plan);
    for(const auto& field:promoted.draft().references) {
        const auto found=std::ranges::find_if(f.editor->draft().references,[&](const auto& r){return r.source==field.source && r.kind==field.kind && r.target_id==field.target_id && r.addend==field.addend;});
        need(found!=f.editor->draft().references.end(),"Create module omitted a reviewed promotion relocation");
    }
}
void unbound_and_legacy() {
    Fixture f;std::erase_if(f.original.project.symbols,[](const auto& s){return s.id=="unknown" || s.id=="q";});
    f.write();f.open();const auto report=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,report.inputs);
    d::apply_create_module(*f.editor,f.image,plan);
    equal_scores(f,report,"unbound_and_legacy",false,2);
    need(std::ranges::count_if(f.editor->draft().references,[](const auto& r){return r.target_id.empty() && r.state==diffzilla::ReferenceState::Accepted;})==2,"Code fields without a target were omitted");
    need(f.editor->undo(),"Cannot undo unbound code fields");
    f.editor->apply("Older relocation",[](Project& p){p.references.push_back({"legacy",{},Rva{0x3080},RelocationKind::Dir32,{},0,{},diffzilla::ReferenceState::Unresolved});});
    const auto older=f.compare();bool refused=false;
    try{(void)d::plan_create_module(f.view(),f.image,older.inputs);}catch(const ValidationError& e){refused=std::string(e.what()).find("convert-relocations")!=std::string::npos;}
    need(refused && f.editor->draft().modules.empty(),"Create module must name convert-relocations and leave an older mapping alone");
}

void seh_fields() {
    Fixture f;f.original.put(0x1000,{0x64,0xa1,0,0,0,0,0xc3});
    f.write("seh.obj",coff({{".text",body({0x64,0xa1,0,0,0,0,0xc3}),text_flags,{{2,1,dir32}}}},
        {{"_f",0,1,external,function_type},{"__except_list",0,0,external}}));
    f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("relocations")==1,"The SEH field was left out of the preview");
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"seh_fields");
    const auto& field=f.editor->draft().references.front();
    const auto target=std::ranges::find(f.editor->draft().symbols,field.target_id,&ProjectSymbol::id);
    need(target!=f.editor->draft().symbols.end() && target->name=="__except_list" && target->absolute_value==0,"SEH lost its proven absolute target");
}
void recipe_scope() {
    Fixture f;f.write();f.open();const auto before=f.compare();
    f.options.retained=before.inputs;f.options.reuse_inputs=true;f.options.capture_create_module=false;
    const auto normal=f.compare();
    need(!normal.inputs.create_module_capture(),"A later comparison retained another run's Create module recipes");
    need(before.inputs.retained_bytes()>normal.inputs.retained_bytes()+sizeof(d::CreateModuleCapture),"The input charge omitted Create module recipes");
}

void borrowed_extent_does_not_change_other_objects() {
    Fixture f;f.original.put_word(0x1009,f.original.base()+0x3028);
    Bytes data;for(unsigned n=1;n<=8;++n)data.u(n,4);
    f.write("data.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));
    f.write("caller.obj",coff({{".text",body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,8,0,0,0,0x5d,0xc3}),text_flags,{{4,1,rel32},{9,2,dir32}}}},
        {{"_f",0,1,external,function_type},{"_g",0,0,external,function_type},{"_t",0,0,external}}));
    f.open();const auto before=f.compare();const std::vector<std::string> keys{"data.obj"};
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"borrowed_extent_does_not_change_other_objects");
    const auto& symbol=*std::ranges::find(f.editor->draft().symbols,"t",&ProjectSymbol::id);
    const ReferenceBinder binder(f.editor->draft());
    need(binder.owner(Rva{0x3028})==symbol.contribution_id && binder.bind(Rva{0x3028}).has_value(),"An ordinary allocation must bind its interior target");
    need(binder.bind(Rva{0x3020})->target_id=="t","The paired original address lost its identity");
}

void inferred_extent_does_not_change_other_objects() {
    Fixture f;f.original.put_word(0x1009,f.original.base()+0x1011);
    f.write("callee.obj",coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}}},{{"_g",0,1,external,function_type}}));
    f.write("caller.obj",coff({{".text",body({0x55,0x8b,0xec,0xe8,0,0,0,0,0xa1,1,0,0,0,0x5d,0xc3}),text_flags,{{4,1,rel32},{9,1,dir32}}}},
        {{"_f",0,1,external,function_type},{"_g",0,0,external,function_type}}));
    f.open();const auto before=f.compare();const std::vector<std::string> keys{"callee.obj"};
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"inferred_extent_does_not_change_other_objects");
    need(ReferenceBinder(f.editor->draft()).bind(Rva{0x1011}).has_value(),"An ordinary created function did not bind its interior target");
}

void duplicate_static_owned_elsewhere() {
    Fixture f;f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});
    f.original.symbol("dup-1").contribution_id="owned";
    f.write();f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"duplicate_static_owned_elsewhere");
    need(std::ranges::find(f.editor->draft().symbols,"dup-1",&ProjectSymbol::id)->contribution_id=="owned","Create module stole a duplicate static");
    need(plan.preview().at("counts").at("modules")==0 && plan.preview().dump().find("_dup has several original symbols")!=std::string::npos,"An unsafe duplicate static was not left alone with an actionable reason");
}
void duplicate_static_ignores_inactive_pair() {
    Fixture f;f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.back().id,Rva{0x3060},4,SectionKind::Data,1});f.original.symbol("dup-1").contribution_id="owned";
    f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:yours.obj","dup-2","_dup");
    f.write();f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("modules")==0,"Creation activated a pair the comparison did not use");
    const auto rows=Json::parse(before.json).at("symbols");
    need(std::ranges::any_of(rows,[](const auto& row){return row.at("name")=="_dup" && row.at("state")=="ambiguous" && !row.contains("saved_pair");}),"The object-keyed duplicate pair was not inactive in this comparison");
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"duplicate_static_ignores_inactive_pair");
    need(std::ranges::find(f.editor->draft().symbols,"dup-1",&ProjectSymbol::id)->contribution_id=="owned","A reviewed duplicate stole the owned copy");
    need(std::ranges::find(f.editor->draft().symbols,"dup-2",&ProjectSymbol::id)->contribution_id.empty(),"Creation guessed the identity of the unowned duplicate");
}
void owned_external_names_keep_their_ownerless_static_ambiguity() {
    Fixture f;f.original.symbol("t").binding=SymbolBinding::Local;auto& project=f.original.project;
    project.modules={{"other","Other","other.obj"}};
    project.contributions={{"owned","other",project.sections.back().id,Rva{0x3080},32,SectionKind::Data,4}};
    f.original.data("owned-t","_t",0x3080,32,SymbolBinding::External);f.original.symbol("owned-t").contribution_id="owned";
    Bytes data;for(unsigned n=1;n<=8;++n){data.u(n,4);f.original.put_word(0x3080+4*(n-1),n);}
    f.write("external.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));f.open();
    const auto rows=Json::parse(f.compare().json).at("symbols");
    need(std::ranges::any_of(rows,[](const auto& row){
        if(row.at("input")!="external.obj" || row.at("name")!="_t" || row.at("state")!="ambiguous")return false;
        auto candidates=row.at("candidates").template get<std::vector<std::string>>();std::ranges::sort(candidates);
        return candidates==std::vector<std::string>{"owned-t","t"} && !row.contains("strict_percent");
    }),"The foreign-static rule changed an owned name with no foreign static");
}
void foreign_externals_do_not_borrow_a_static_home() {
    for(const bool known_foreign:{false,true}) {
        Fixture f;f.original.symbol("t").binding=SymbolBinding::Local;auto& project=f.original.project;
        project.modules={{"home","Home","home.obj"}};
        if(known_foreign)project.modules.push_back({"foreign","Foreign","external.obj"});
        project.contributions={{"data","home",project.sections.back().id,Rva{0x3020},32,SectionKind::Data,4}};
        f.original.symbol("t").contribution_id="data";
        Bytes data;for(unsigned n=1;n<=8;++n)data.u(n,4);
        if(!known_foreign)f.write("home.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,static_symbol}}));
        f.write("external.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));f.open();
        const auto rows=Json::parse(f.compare().json).at("symbols");
        need(std::ranges::any_of(rows,[](const auto& row){return row.at("input")=="external.obj" && row.at("name")=="_t"
            && row.at("state")=="unpaired" && !row.contains("strict_percent");}),"A foreign external borrowed the static's home");
    }
}
void one_foreign_object_cannot_borrow_an_absent_static_home() {
    Fixture f;f.original.symbol("t").binding=SymbolBinding::Local;
    auto& project=f.original.project;project.modules={{"home","Home","home.obj"}};
    project.contributions={{"data","home",project.sections.back().id,Rva{0x3020},32,SectionKind::Data,4}};
    f.original.symbol("t").contribution_id="data";
    Bytes data;for(unsigned n=1;n<=8;++n)data.u(n,4);
    f.write("external.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));f.open();
    const auto before=f.compare();const auto rows=Json::parse(before.json).at("symbols");
    need(std::ranges::any_of(rows,[](const auto& row){return row.at("input")=="external.obj" && row.at("name")=="_t"
        && row.at("state")=="unpaired" && !row.contains("strict_percent");}),"The only input borrowed an absent module's static");
    const std::vector<StableId> selection{"external.obj"};
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,selection);
    d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"one_foreign_object_cannot_borrow_an_absent_static_home");
}
void a_reviewed_external_can_pair_with_another_modules_static() {
    Fixture f;f.original.symbol("t").binding=SymbolBinding::Local;
    auto& project=f.original.project;project.modules={{"home","Home","home.obj"}};
    project.contributions={{"data","home",project.sections.back().id,Rva{0x3020},32,SectionKind::Data,4}};
    f.original.symbol("t").contribution_id="data";
    project.diff_configuration=with_diff_pair(project.diff_configuration,"object:external.obj","t","_t");
    Bytes data;for(unsigned n=1;n<=8;++n)data.u(n,4);
    f.write("external.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));f.open();
    const auto rows=Json::parse(f.compare().json).at("symbols");
    need(std::ranges::any_of(rows,[](const auto& row){return row.at("input")=="external.obj" && row.at("name")=="_t"
        && row.at("pairing_rule")=="saved" && row.at("strict_percent")==100.0;}),"An explicit reviewed pair with another module's static was ignored");
}
void binding_and_competition_stay_the_same() {
    Fixture f;f.original.symbol("t").binding=SymbolBinding::Local;
    Bytes data;for(unsigned n=1;n<=8;++n)data.u(n,4);
    f.write("static.obj",coff({{".data",data,data_flags,{}}},{{"_t",0,1,static_symbol}}));
    for(const auto* path:{"external-a.obj","external-b.obj"}) f.write(path,coff({{".data",data,data_flags,{}}},{{"_t",0,1,external}}));
    f.open();const auto before=f.compare();const std::vector<std::string> keys{"static.obj"};
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);d::apply_create_module(*f.editor,f.image,plan);
    const auto after=Json::parse(f.compare().json);for(const auto& row:after.at("symbols"))if(row.at("input")=="external-a.obj" || row.at("input")=="external-b.obj")
        need(row.at("state")=="several-objects" && row.at("strict_percent").is_null(),"An external paired with a static in another module");
    equal_scores(f,before,"binding_and_competition_stay_the_same");
}

void created_modules_keep_scoped_edits() {
    Fixture f;f.write();f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    d::apply_create_module(*f.editor,f.image,plan);
    const auto saved=commit_project_changes(f.editor->base(),f.editor->prepare_save("Create modules"));
    detail::RevisionEditor editor(saved.snapshot);SymbolPatch patch;patch.display_name="Display name";
    const std::vector<Operation> operations{SymbolOperation{"f",EditMode::Update,patch}};
    Observe observe;need(editor.apply(operations,"Set display name").changed,"The display name edit was not applied");
    need(editor.undo() && editor.redo(),"The display name edit did not replay");
    const auto work=editor.work();
    need(work.materializations==0 && work.fallback_applies==0 && work.native_applies==1,"Create module made a later small mapping edit copy the full project");
    need(observed_reads.empty(),"A later mapping edit read compiler outputs");
}
void ignored_object_decisions() {
    Fixture f;f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.front().id,Rva{0x1000},15,SectionKind::Code,1});
    f.original.symbol("f").contribution_id="owned";
    f.original.project.references.push_back({"call","owned",Rva{0x1004},RelocationKind::Rel32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    f.original.project.references.push_back({"load","owned",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008},diffzilla::ReferenceState::Accepted});
    f.original.project.diff_configuration=with_diff_pair(f.original.project.diff_configuration,"object:yours.obj","f","_z");
    f.write("yours.obj",renamed_object());f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);d::apply_create_module(*f.editor,f.image,plan);
    equal_scores(f,before,"ignored_object_decisions");
    need(f.editor->draft().diff_configuration.pairs().size()==1,"An unused object pair became active");
}
void mask_keeps_no_module_scope() {
    Fixture f;f.original.project.modules.push_back({"other","Other","other.obj"});
    f.original.project.contributions.push_back({"owned","other",f.original.project.sections.front().id,Rva{0x1000},15,SectionKind::Code,1});
    f.original.symbol("f").contribution_id="owned";
    f.original.project.references.push_back({"call","owned",Rva{0x1004},RelocationKind::Rel32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Accepted});
    f.original.project.references.push_back({"load","owned",Rva{0x1009},RelocationKind::Dir32,"gArr",8,Rva{0x3008},diffzilla::ReferenceState::Accepted});
    auto object=your_object(false);object.at(100)=std::byte{0x90};
    DiffMask mask;mask.id="wide";mask.image_sha256=f.image.sha256();mask.unit="object:yours.obj";
    mask.location=DiffMaskLocation::Rva;mask.offset=0x1000;mask.size=48;mask.note="Synthetic range";
    f.original.project.diff_configuration=with_diff_mask(f.original.project.diff_configuration,mask);
    f.write("yours.obj",object);f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"mask_keeps_no_module_scope");
}

void object_problems_leave_only_that_object_alone() {
    for(unsigned problem=0;problem<5;++problem) {
        Fixture f;
        if(problem==2) f.original.project.references.push_back({"struck",{},Rva{0x1004},RelocationKind::Rel32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Rejected});
        if(problem==1) f.write("bad.obj",coff({{".text",body({0xe8,0,0,0,0,0xc3}),text_flags,{{1,1,7}}}},{{"_f",0,1,external,function_type},{"_g",0,0,external,function_type}}));
        else f.write("bad.obj");
        f.write("good.obj",coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}}));
        f.open();const auto report=f.compare();
        if(problem==0) fs::last_write_time(f.objects/"bad.obj",fs::last_write_time(f.objects/"bad.obj")+std::chrono::seconds(2));
        if(problem>=3) {
            auto capture=std::const_pointer_cast<d::CreateModuleCapture>(report.inputs.create_module_capture());
            for(auto& input:capture->objects) if(input.path=="bad.obj") for(auto& symbol:fixture_symbols(input)) if(!symbol.fields.empty()) {
                symbol.fields.front().observed_address.reset();symbol.fields.front().target_address=f.image.image_base()-1;symbol.fields.front().addend=problem==4?INT64_MAX:0;
                if(problem==4)symbol.fields.front().target_address=UINT64_MAX;
            }
        }
        const auto plan=d::plan_create_module(f.view(),f.image,report.inputs);
        need(plan.preview().at("counts").at("modules")==1,"A per-object problem blocked the other object or partly created the bad object");
        const auto& left=plan.preview().at("objects").at(0).at("left_alone");
        need(left.size()==1 && left[0]["reason"]==left[0]["message"],"Per-object preview reason differs from its refusal message");
        const auto reason=left[0]["message"].get<std::string>();need(reason.find("bad.obj")!=reason.npos && reason.find("_f")!=reason.npos,"Per-object problem omitted the object or symbol");
        d::apply_create_module(*f.editor,f.image,plan);
        need(f.editor->draft().modules.size()==1 && f.editor->draft().modules.front().object_path=="good.obj","A bad object was partly created");
    }
}
// The preview is UTF-8 text. An object with another kind of name is left alone, and the others are not.
void a_name_that_is_not_utf8_leaves_only_its_object_alone() {
    for(const bool function:{true,false}) {
        Fixture f;
        if(function) f.write("bad.obj",coff({{".text",body({0xc3}),text_flags,{}}},{{"f\xdc_",0,1,external,function_type}}));
        else f.write("bad.obj",coff({{".data",body({0,0,0,0}),data_flags,{{0,1,dir32}}}},{{"_gArr",0,1,external},{"f\xdc_",0,0,external,function_type}}));
        f.write("good.obj",coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}}));
        f.open();const auto plan=d::plan_create_module(f.view(),f.image,f.compare().inputs);
        (void)plan.preview().dump(2);
        need(plan.preview().at("counts").at("modules")==1,"A name that is not UTF-8 blocked the other object");
        const auto& left=plan.preview().at("objects").at(0).at("left_alone");
        need(left.size()==1 && left[0]["code"]=="name-not-utf8" && left[0]["name"]=="f\\xdc_" &&
             left[0]["message"]=="bad.obj: f\\xdc_ has a name that is not UTF-8. Rename it in your source and compare again.","The preview does not say which name is not UTF-8",&left);
        d::apply_create_module(*f.editor,f.image,plan);
        need(f.editor->draft().modules.size()==1 && f.editor->draft().modules.front().object_path=="good.obj","An object with a name that is not UTF-8 was created");
    }
}
void preview_uses_retained_inputs_and_global_comdats() {
    Fixture f;f.write();f.open();f.options.capture_create_module=false;const auto before=f.compare();f.options.retained=before.inputs;
    need(!before.inputs.create_module_capture(),"The Project-size comparison unexpectedly retained creation recipes");
    Observe observe;const auto report=d::collect_create_module(f.view(),f.image,f.options);
    need(observed_reads.empty(),"Create module reread retained Project-size objects");
    need(report.inputs.create_module_capture()!=nullptr,"Retained inputs lost their creation recipe");
    auto stripped=report.inputs.without_create_module_capture();need(!stripped.create_module_capture() && stripped.input_count()==1,"Refresh inputs retained preview recipes");
    detail::set_output_read_observer(nullptr);
    Fixture shared;shared.write("plain.obj",coff({{".data",body({0,0,0,0}),data_flags,{}}},{{"_gArr",0,1,external}}));
    shared.write("shared.obj",coff({{".data",body({0,0,0,0}),data_flags|0x1000,{}}},{{"_gArr",0,1,external}}));shared.open();const auto compared=shared.compare();
    const std::vector<std::string> keys{"plain.obj"};const auto plan=d::plan_create_module(shared.view(),shared.image,compared.inputs,keys);
    need(plan.preview().at("counts").at("symbols")==0 && plan.preview().at("objects").at(0).at("left_alone").at(0).at("reason")=="comdat","Creation ignored a COMDAT definition in another object");
}
void absolute_object_keys_ignore_windows_case() {
#ifdef _WIN32
    Fixture f;f.write();f.open();const auto before=f.compare();auto key=fs::absolute(f.objects/"yours.obj").generic_string();
    for(auto& c:key) if(c>='a' && c<='z') c=static_cast<char>(c-'a'+'A');
    const std::vector<std::string> keys{key};const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);
    need(plan.preview().at("counts").at("symbols")==5,"An absolute object path depended on Windows letter case");
#else
    need(true,"Windows-only path rule");
#endif
}

void origin_detail_is_not_engine_policy() {
    Fixture f;f.write();f.open();const auto before=f.compare();
    d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs));const auto created=f.compare();
    f.editor->apply("Edit origin description",[](Project& p){for(auto& table:p.extra_tables) for(auto& row:table.rows)
        if(row.size()==6 && row[1]=="create-module-v1")row[5]="{unfinished description";});
    need(scores(created)==scores(f.compare()),"An origin description changed engine policy or broke comparison");
}
void stale_apply_keeps_the_reviewed_names() {
    Fixture f;f.original.project.modules.push_back({"existing","a","older.obj"});f.write("a.obj",your_object(false));
    f.write("a (2).obj",coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}}));f.open();const auto before=f.compare();
    const auto reviewed=d::plan_create_module(f.view(),f.image,before.inputs);
    need(reviewed.preview().dump().find("a (3)")!=std::string::npos,"Name fixture did not reserve two clashing names");
    fs::last_write_time(f.objects/"a (2).obj",fs::last_write_time(f.objects/"a (2).obj")+std::chrono::seconds(2));
    Observe observe;const auto current=d::current_create_module_plan(f.view(),f.image,reviewed);
    need(current.preview().at("counts").at("modules")==1 && current.digest()==reviewed.digest(),"Stale apply lost its reviewed subset or review digest");
    d::apply_create_module(*f.editor,f.image,reviewed);
    const auto kept=std::ranges::find(f.editor->draft().modules,"a.obj",&Module::object_path);
    need(kept!=f.editor->draft().modules.end() && kept->name=="a (3)","Apply chose a name that was absent from its preview");
    need(observed_reads.empty() && f.editor->undo_labels().size()==1,"Stale apply read outputs or split the bulk change");
}
void missing_selection_is_a_preview_row() {
    Fixture f;f.write();f.open();const auto before=f.compare();const std::vector<std::string> keys{"missing.obj","yours.obj"};
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs,keys);
    need(plan.preview().at("counts").at("modules")==1 && plan.preview().dump().find("missing.obj: (symbols unavailable) is absent")!=std::string::npos,"A missing selected object refused the complete call");
}
void definition_projection_work_is_shared() {
    const auto measure=[](std::size_t count) {
        test::TempDir temp{"create-module-definition-work"};auto input=scale_input(temp.path()/"objects",count,false);
        for(auto& symbol:input.project.symbols)symbol.size=8;
        const auto image=parse_pe(input.bytes);save_project_new(input.project,temp.path()/"project");ProjectEditor editor(load_project_snapshot(temp.path()/"project"));
        d::ImageModeOptions options;options.rebuilt_root=temp.path()/"objects";
        const auto work=d::definition_projection_rows();const auto report=d::collect_create_module(ProjectReadView::retain(editor.retain_revision()),image,options);
        need(report.unreadable==0,"Projection work fixture did not compare every object");
        const auto rows=d::definition_projection_rows()-work;std::cout<<count<<" objects: "<<rows<<" standalone definition projection rows\n";return rows;
    };
    const auto small=measure(32),large=measure(64);
    need(large<=2*small+128 && large<=64*8,"Definition projection rebuilds the full symbol lookup for each data symbol");
}
void copied_capture_inputs_are_charged() {
    Fixture f;f.write();f.open();const auto report=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,report.inputs);
    const auto inputs=report.inputs.create_module_capture()->retained_bytes;
    const auto preview=4*plan.preview().dump(-1,' ',false,Json::error_handler_t::replace).size();
    need(plan.retained_bytes()>=preview+2*inputs,"Plan does not charge its two extra copies of captured inputs");
}
void per_object_failure_is_atomic() {
    Fixture f;f.write();f.write("good.obj",coff({{".data",body({0x77,0,0,0}),data_flags,{}}},{{"_after",0,1,external}}));f.open();
    const auto before=f.compare();
    fs::rename(f.objects/"yours.obj",f.objects/"moved.obj");
    auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("modules")==1,"One moved object blocked the good object");
    need(d::apply_create_module(*f.editor,f.image,plan),"Good object was not created");
    need(f.editor->draft().modules.size()==1 && f.editor->draft().modules.front().object_path=="good.obj","Moved object was partly created");
}
void struck_out_ownerless_record_is_attached() {
    Fixture f;f.original.project.references.push_back({"struck",{},Rva{0x3024},RelocationKind::Dir32,"g",0,Rva{0x1010},diffzilla::ReferenceState::Rejected});
    f.write();f.open();const auto before=f.compare();const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
    need(plan.preview().at("counts").at("symbols")==5,"A struck out ownerless record prevented creation");
    d::apply_create_module(*f.editor,f.image,plan);
    const auto row=std::ranges::find(f.editor->draft().references,"struck",&ProjectReference::id);
    need(!row->contribution_id.empty() && row->state==diffzilla::ReferenceState::Rejected,"Creation restored or left behind a struck out record");
    equal_scores(f,before,"struck_out_ownerless_record_is_attached");
}

// A changed size would make storage proofs of other modules stale. Creating a module sets none.
void creation_leaves_recorded_sizes_alone() {
    for(const bool unsized : {false,true}) {
        Fixture f;f.write();
        if(unsized)for(auto& symbol:f.original.project.symbols)symbol.size.reset();
        f.open();
        const auto symbols=f.editor->draft().symbols;
        const auto plan=d::plan_create_module(f.view(),f.image,f.compare().inputs);
        need(plan.preview().at("counts").at("symbols")>0,"The fixture creates nothing");
        d::apply_create_module(*f.editor,f.image,plan);
        std::size_t attached=0;
        for(const auto& old:symbols) {
            const auto now=std::ranges::find(f.editor->draft().symbols,old.id,&ProjectSymbol::id);
            need(now!=f.editor->draft().symbols.end() && now->size==old.size,"Creating a module changed a symbol's size");
            attached+=now->contribution_id!=old.contribution_id;
        }
        need(attached>0,"The fixture attaches no recorded symbol");
    }
}
void created_allocation_moves_save_and_reopen() {
    for (const bool range : {false,true}) {
        Fixture f;f.write();f.open();const auto before=f.compare();
        d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs));
        f.editor->apply("Add destination",[](Project& p){p.modules.push_back({"destination","Destination","destination.obj"});});
        const auto saved=commit_project_changes(f.editor->base(),f.editor->prepare_save("Create module"));
        detail::RevisionEditor editor(saved.snapshot);
        const auto all_symbols=editor.draft().symbols();
        const auto allocation=std::ranges::find(all_symbols,"t",&ProjectSymbol::id)->contribution_id;
        if(range) {
            auto image=std::make_shared<const PeImage>(f.image);
            const auto review=d::prepare_ownership_range(editor.draft(),image,{"t","destination",Rva{0x3020},0x3030});
            need(d::apply_ownership_range(editor,review,image),"Ownership move did not apply");
        } else {
            ContributionPatch patch;patch.module_id="destination";
            const std::vector<Operation> ops{ContributionOperation{allocation,EditMode::Update,patch}};
            need(editor.apply(ops,"Move allocation").changed,"Native allocation move did not apply");
        }
        const auto valid=[&] {auto changes=editor.prepare_save("Move created allocation");
            const auto result=commit_project_changes(editor.base(),changes);
            need(load_project_snapshot(f.root).project().contributions.size()==result.snapshot.project().contributions.size(),"Moved allocation did not reopen");
            editor.mark_saved(result.snapshot);};
        valid();need(editor.undo(),"Move Undo failed");valid();need(editor.redo(),"Move Redo failed");valid();
    }
}
void created_allocation_toml_move() {
    Fixture f;f.write();f.open();const auto before=f.compare();
    d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs));
    f.editor->apply("Add destination",[](Project& p){p.modules.push_back({"destination","Destination","destination.obj"});});
    const auto created=commit_project_changes(f.editor->base(),f.editor->prepare_save("Create module"));
    ProjectEditor editor(created.snapshot);
    const auto allocation=std::ranges::find(editor.draft().symbols,"t",&ProjectSymbol::id)->contribution_id;
    const auto request=f.temp.path()/"move.toml";
    std::ofstream stream(request,std::ios::binary);stream<<"schema_version = 1\ndescription = \"Move allocation\"\nbase_digest = \""<<created.snapshot.project().digest
        <<"\"\n[[edit]]\nop = \"contribution\"\nid = \""<<allocation<<"\"\nmodule = \"destination\"\n";stream.close();
    apply_edit_request(editor,request);
    need(editor.undo() && editor.redo(),"TOML move did not replay");
    commit_project_changes(editor.base(),editor.prepare_save("Move created allocation"));(void)load_project_snapshot(f.root);
}
void created_records_can_be_removed() {
    for(const bool module : {false,true}) {
        Fixture f;f.write();f.open();const auto before=f.compare();
        d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs));
        const auto owner=f.editor->draft().modules.front().id;
        const auto allocation=std::ranges::find(f.editor->draft().symbols,"t",&ProjectSymbol::id)->contribution_id;
        const auto created_digest=f.editor->prepare_save("Before removal").after_digest();
        f.editor->apply("Remove created record",[&](Project& p){
            for(auto& symbol:p.symbols) if(module || symbol.contribution_id==allocation) symbol.contribution_id.clear();
            std::erase_if(p.references,[&](const auto& field){return module || field.contribution_id==allocation;});
            if(module) {std::vector<StableId> ids;for(const auto& c:p.contributions) if(c.module_id==owner)ids.push_back(c.id);
                for(const auto& id:ids)remove_contribution(p,id);remove_module(p,owner);}
            else remove_contribution(p,allocation);
        });
        need(f.editor->undo(),"Remove created record Undo failed");
        need(f.editor->prepare_save("After Undo").after_digest()==created_digest,"Undo did not restore the created records exactly");
        need(f.editor->redo(),"Remove created record Redo failed");
        commit_project_changes(f.editor->base(),f.editor->prepare_save("Remove created record"));
        (void)load_project_snapshot(f.root);
    }
}
void preview_does_not_write_a_store() {
    Fixture f;f.write();f.open();const auto report=d::collect_create_module(f.view(),f.image,f.options);
    need(!report.json.empty() && !fs::exists(f.root/".local"/"create-module"),"Create module preview wrote an unused results store");
}
void created_and_handmade_reports_agree() {
    Fixture f;f.write("yours.obj",coff({{".text",body({0xe8,0,0,0,0,0xc3,0x33,0xc0,0xc3}),text_flags,{{1,1,rel32}}}},
        {{"_f",0,1,external,function_type},{"_g",6,1,external,function_type}}));f.open();const auto before=f.compare();
    d::apply_create_module(*f.editor,f.image,d::plan_create_module(f.view(),f.image,before.inputs));
    const auto created=f.compare();
    f.editor->apply("Remove origin description",[](Project& p){
        for(auto& t:p.extra_tables) if(t.path.starts_with("evidence/"))
            std::erase_if(t.rows,[](const auto& r){return r.size()==6 && r[1]=="create-module-v1";});
        for(auto& c:p.contributions) c.provenance.clear();
    });
    const auto handmade=f.compare();
    auto created_json=Json::parse(created.json),handmade_json=Json::parse(handmade.json);
    // Removing the origin records changes the mapping digest, not its report.
    created_json["project"].erase("mapping_digest");handmade_json["project"].erase("mapping_digest");
    need(created_json==handmade_json && created.text==handmade.text,"Created records changed engine behavior compared with identical hand-made records");
}

void partitioned_decisions() {
    Fixture f;constexpr unsigned count=2300;const unsigned size=(count*4+511)/512*512;
    f.original.bytes.resize(0x800+size);testing::put_section(f.original.bytes,2,".data",0x3000,size,0x800,size,0xc0000040);
    testing::put32(f.original.bytes,testing::SyntheticPe::optional+56,(0x3000+size+4095)/4096*4096);
    f.original.project=create_project(parse_pe(f.original.bytes),"Pairs","original.exe");
    Bytes bytes;
    std::vector<RawSymbol> symbols;
    std::vector<std::vector<std::string>> pairs;
    for(unsigned n=0;n<count;++n) {
        const auto id="value-"+std::to_string(n),name="_v"+std::to_string(n),renamed="_r"+std::to_string(n);
        f.original.project.symbols.push_back({id,name,{},{},Rva{0x3000+4*n},SymbolBinding::External,SymbolKind::Data,4});
        bytes.u(0,4);symbols.push_back({renamed,4*n,1,external});
        pairs.push_back({"pair-"+std::to_string(n),"object:yours.obj",id,renamed});
    }
    auto files=f.original.project.diff_configuration.files();files["diff/pairs.csv"]=write_csv({"id","unit","target","base_symbol"},pairs);
    f.original.project.diff_configuration=parse_diff_configuration(files);
    f.write("yours.obj",coff({{".data",bytes,data_flags,{}}},symbols));f.open();const auto before=f.compare();
    const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);d::apply_create_module(*f.editor,f.image,plan);equal_scores(f,before,"partitioned_decisions");
    need(f.editor->draft().diff_configuration.pairs().size()==count*2,"Pairs were lost across decision partitions");
    need(f.editor->draft().diff_configuration.files().at("diff/pairs.csv")==files.at("diff/pairs.csv"),"Create module rewrote existing decisions");
}

}
// Another object that the comparison has not read can define the same names, and none of its symbols are known.
enum class Unread { Missing, Writing };
void with_unread_peer(Unread kind,const std::function<void(Fixture&,const fs::path&)>& check) {
    Fixture f;two_tables(f);f.write("tables.obj",tables_object());
    const auto peer=f.objects/"peer.obj";
    if(kind==Unread::Writing) std::ofstream(peer,std::ios::binary)<<"L\x01";
    f.open();f.options.expected_objects={"tables.obj","peer.obj"};
    detail::OutputReadWait wait;
    wait.recently_written=[](auto){return false;};
    wait.may_be_unfinished=[](auto){return true;};
    wait.retry=[](const fs::path& path,bool locked){throw detail::OutputStillWriting(path.filename().string()+" is still being written.",locked);};
    const detail::ScopedOutputReadWait unsettled(wait);
    check(f,peer);
}
void an_object_not_read_yet_can_own_a_variable() {
    for(const auto kind:{Unread::Missing,Unread::Writing}) with_unread_peer(kind,[&](Fixture& f,const fs::path& peer) {
        const bool missing=kind==Unread::Missing;
        const auto before=f.compare();
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        const auto row=review_row(plan,"tb");
        const auto reason=row.at("reason").get<std::string>();
        need(row.at("selectable")==true && row.at("ticked")==false && row.at("code")=="owner-not-certain","A variable is ticked although another object can own it",&row);
        need(reason.starts_with(missing ? "_tableB can belong to peer.obj, which is missing. Build that file and compare again."
            : "_tableB can belong to peer.obj, which is still being written. Compare again when it is finished."),"The reason doesn't fit the file",&row);
        // You can still decide.
        const std::vector<StableId> ticks{"tb"};
        need(d::select_create_module_symbols(f.view(),f.image,plan,ticks).preview().at("counts").at("symbols")==1,"A ticked row was refused");
        // The file is complete now, so the comparison no longer says whose the variables are.
        testing::PdbDiffFixture::write(peer,tables_object());
        const auto stale=missing ? "peer.obj was missing, and is back since the comparison. Compare the objects and preview Create module again."
            : "peer.obj was still being written, and changed or moved after the comparison. Compare the objects and preview Create module again.";
        for(const auto& action:std::vector<std::function<void()>>{
                [&]{(void)d::select_create_module_symbols(f.view(),f.image,plan,ticks);},
                [&]{(void)d::current_create_module_plan(f.view(),f.image,plan);},
                [&]{(void)d::apply_create_module(*f.editor,f.image,plan);},
                [&]{auto draft=f.editor->draft();d::install_create_module(draft,f.image,plan);}})
            need(refusal(action)==stale,"A preview without the finished file was applied: "+refusal(action));
        need(f.editor->draft().modules.empty(),"A refused apply changed the mapping");
        if(!missing) return;
        // A review prepared from that comparison after the file came back has not read it either.
        auto again=f.options;again.previous_inputs=before.inputs;again.reuse_inputs=true;again.retained=before.inputs;again.rebind_retained=true;
        const auto late=d::image_mode_report(f.view(),f.image,again);
        const auto late_plan=d::plan_create_module(f.view(),f.image,late.inputs);
        need(refusal([&]{(void)d::current_create_module_plan(f.view(),f.image,late_plan);})==stale,"A file that came back was called read");
    });
}
void the_default_apply_adds_no_empty_module() {
    // tables.obj has a module already; new.obj has none, and nothing of either is certain.
    for(const bool owned:{false,true}) with_unread_peer(Unread::Missing,[&](Fixture& f,const fs::path&) {
        if(owned) f.editor->apply("Own a table",[&](Project& p) {
            p.modules.push_back({"tables","tables","tables.obj"});
            p.contributions.push_back({"ta-bytes","tables",p.sections.back().id,Rva{0x3080},8,SectionKind::Data,1});
            std::ranges::find(p.symbols,"ta",&ProjectSymbol::id)->contribution_id="ta-bytes";
        });
        const auto before=f.compare();
        const auto plan=d::plan_create_module(f.view(),f.image,before.inputs);
        need(plan.preview().at("counts").at("modules")==(owned ? 0 : 1),"The preview lost the module to add",&plan.preview().at("counts"));
        need(review_row(plan,"tb").at("ticked")==false,"The fixture has a certain row");
        const auto current=d::current_create_module_plan(f.view(),f.image,plan,nullptr,true);
        need(current.digest()==plan.digest() && current.preview().at("counts").at("modules")==0,"An empty module would be added",&current.preview().at("counts"));
        const auto& object=current.preview().at("objects").at(0);
        const auto& changes=current.preview().at("changes");
        const auto kinds=[&](std::string_view kind){return std::ranges::count_if(changes,[&](const auto& row){return row.at("kind").get<std::string>()==kind;});};
        const auto told=std::ranges::count_if(changes,[](const auto& row){return row.at("kind")=="left-alone" && row.at("code")=="nothing-ticked"
            && row.at("message")=="tables.obj: No row of this object is ticked, so it gets no module. Tick the rows to add.";});
        if(owned) {
            need(object==plan.preview().at("objects").at(0) && told==0,"The object of an existing module changed",&object);
        } else {
            need(told==1 && object.at("left_alone").back().at("code")=="nothing-ticked" && object.at("module").at("new")==false,"The object without a module is not explained",&object);
            need(object.at("review_rows")==plan.preview().at("objects").at(0).at("review_rows") && kinds("module")==0 && kinds("evidence")==0 && kinds("source")==0,"The left-out object lost its rows or adds records",&changes);
        }
        auto draft=f.editor->draft();const auto modules=draft.modules.size();
        d::install_create_module(draft,f.image,current);
        const bool proofs=current.preview().at("counts").at("relocations")!=0;
        need(draft.modules.size()==modules && proofs==owned,"The default apply wrote the wrong records",&current.preview().at("counts"));
        if(owned) return;
        need(!d::apply_create_module(*f.editor,f.image,current) && f.editor->undo_labels().empty(),"Nothing to add is an undo step");
        // Rows chosen in a review, even none, still create the module that it shows.
        need(d::apply_create_module(*f.editor,f.image,d::select_create_module_symbols(f.view(),f.image,plan,{})) && f.editor->draft().modules.size()==1,"The review's module was not created");
    });
}
int main(int argc,char** argv) {return diffzilla::test::run(argc,argv,{
    {"an_object_not_read_yet_can_own_a_variable", an_object_not_read_yet_can_own_a_variable},
    {"the_default_apply_adds_no_empty_module", the_default_apply_adds_no_empty_module},
    {"neighbour_fallthrough", [] { neighbouring_fallthrough(false, true); }},
    {"neighbour_fallthrough_after_many_calls", [] { neighbouring_fallthrough(true, true); }},
    {"neighbour_return_after_many_calls", [] { neighbouring_fallthrough(true, false); }},
    {"save_undo_save_redo", create_module_save_undo_save_redo},
    {"retained_refresh_reports_an_object_outside_the_folder", retained_refresh_reports_an_object_outside_the_folder},
    {"fallthrough_with_an_unticked_successor_leaves_other_objects_available", fallthrough_with_an_unticked_successor_leaves_other_objects_available},
    {"fallthrough_into_unavailable_successor", fallthrough_into_unavailable_successor},
    {"fallthrough_chain_into_unavailable_successor", fallthrough_chain_into_unavailable_successor},
    {"scoped_trial_validation_retries_full_context", scoped_trial_validation_retries_full_context},
    {"scoped_trial_keeps_scoring_preferences", scoped_trial_keeps_scoring_preferences},
    {"scoped_preview_matches_full_context", scoped_preview_matches_full_context},
    {"layout_hazard_drops_only_the_flagged_function",layout_hazard_drops_only_the_flagged_function},
    {"exhausted_layout_rounds_leave_only_the_object_alone",exhausted_layout_rounds_leave_only_the_object_alone},
    {"object_problems_leave_only_that_object_alone",object_problems_leave_only_that_object_alone},{"preview_uses_retained_inputs_and_global_comdats",preview_uses_retained_inputs_and_global_comdats},{"absolute_object_keys_ignore_windows_case",absolute_object_keys_ignore_windows_case},{"origin_detail_is_not_engine_policy",origin_detail_is_not_engine_policy},{"stale_apply_keeps_the_reviewed_names",stale_apply_keeps_the_reviewed_names},{"missing_selection_is_a_preview_row",missing_selection_is_a_preview_row},{"definition_projection_work_is_shared",definition_projection_work_is_shared},{"copied_capture_inputs_are_charged",copied_capture_inputs_are_charged},{"per_object_failure_is_atomic",per_object_failure_is_atomic},{"struck_out_ownerless_record_is_attached",struck_out_ownerless_record_is_attached},{"creation_leaves_recorded_sizes_alone",creation_leaves_recorded_sizes_alone},{"created_allocation_moves_save_and_reopen",created_allocation_moves_save_and_reopen},{"created_allocation_toml_move",created_allocation_toml_move},{"created_records_can_be_removed",created_records_can_be_removed},{"preview_does_not_write_a_store",preview_does_not_write_a_store},{"created_and_handmade_reports_agree",created_and_handmade_reports_agree},{"ignored_object_decisions",ignored_object_decisions},{"mask_keeps_no_module_scope",mask_keeps_no_module_scope},{"partitioned_decisions",partitioned_decisions},{"inferred_extent_does_not_change_other_objects",inferred_extent_does_not_change_other_objects},{"duplicate_static_owned_elsewhere",duplicate_static_owned_elsewhere},{"duplicate_static_ignores_inactive_pair",duplicate_static_ignores_inactive_pair},{"binding_and_competition_stay_the_same",binding_and_competition_stay_the_same},
    {"a_reviewed_external_can_pair_with_another_modules_static",a_reviewed_external_can_pair_with_another_modules_static},
    {"score_regression_is_opt_in_and_masks_do_not_choose",score_regression_is_opt_in_and_masks_do_not_choose},
    {"scores_follow_the_selected_relocation_target", scores_follow_the_selected_relocation_target},
    {"renamed_data_uses_its_original_symbol", renamed_data_uses_its_original_symbol},
    {"renamed_module_reserves_the_suggested_name", renamed_module_reserves_the_suggested_name},
    {"renamed_object_is_never_created_from_its_old_capture", renamed_object_is_never_created_from_its_old_capture},
    {"owned_external_names_keep_their_ownerless_static_ambiguity",owned_external_names_keep_their_ownerless_static_ambiguity},
    {"one_foreign_object_cannot_borrow_an_absent_static_home",one_foreign_object_cannot_borrow_an_absent_static_home},{"foreign_externals_do_not_borrow_a_static_home",foreign_externals_do_not_borrow_a_static_home},{"oracle",oracle},{"storage_past_stored_bytes_is_bss",storage_past_stored_bytes_is_bss},{"stale_and_moved",stale_and_moved},{"reviewed_renames",reviewed_renames},
    {"path_key_override_keeps_existing_module",path_key_override_keeps_existing_module},{"module_paths_and_owners",module_paths_and_owners},{"same_base_name",same_base_name},{"data_evidence",data_evidence},{"data_field_evidence_is_shared",data_field_evidence_is_shared},
    {"two_tables_one_odd_pointer",two_tables_one_odd_pointer},{"odd_pointer_strict_score_never_rises",odd_pointer_strict_score_never_rises},
    {"created_module_warns_in_export_until_made",created_module_warns_in_export_until_made},
    {"excusing_mapping_drop_starts_unticked",excusing_mapping_drop_starts_unticked},{"pointer_not_an_address_is_a_number",pointer_not_an_address_is_a_number},
    {"numbered_target_is_a_number",numbered_target_is_a_number},{"pointer_into_your_own_section_is_a_number",pointer_into_your_own_section_is_a_number},
    {"target_without_a_mapping_symbol_is_a_number",target_without_a_mapping_symbol_is_a_number},{"struck_out_place_stays_struck_out",struck_out_place_stays_struck_out},
        {"original_place_without_a_name_shows_its_address",original_place_without_a_name_shows_its_address},
        {"section_target_that_agrees_is_a_number",section_target_that_agrees_is_a_number},
        {"changed_object_rows_have_no_numbers",changed_object_rows_have_no_numbers},
    {"code_after_another_modules_static_gets_no_target",code_after_another_modules_static_gets_no_target},
    {"pointer_to_another_modules_static_is_a_number",pointer_to_another_modules_static_is_a_number},
    {"pointer_to_an_unowned_static_follows_the_selection",pointer_to_an_unowned_static_follows_the_selection},
    {"a_number_waiting_for_a_static_records_the_static",a_number_waiting_for_a_static_records_the_static},
    {"one_symbol_note_uses_the_object_page_button",one_symbol_note_uses_the_object_page_button},
    {"places_of_an_object_left_alone_are_listed_again",places_of_an_object_left_alone_are_listed_again},
    {"a_changed_tick_leaves_the_same_object_alone",a_changed_tick_leaves_the_same_object_alone},
    {"numbers_of_an_object_left_alone_are_shown_again",numbers_of_an_object_left_alone_are_shown_again},
    {"owned_data_scope_agrees_with_the_full_mapping_past_its_allocation",owned_data_scope_agrees_with_the_full_mapping_past_its_allocation},
    {"overlapping_fields_and_large_addends_are_numbers",overlapping_fields_and_large_addends_are_numbers},{"code_fields_keep_todays_behaviour",code_fields_keep_todays_behaviour},
    {"fixed_value_refusals_stay_whole_object",fixed_value_refusals_stay_whole_object},{"stale_preview_is_refused",stale_preview_is_refused},
    {"each_plan_has_the_records_digest_of_its_mapping",each_plan_has_the_records_digest_of_its_mapping},
    {"object_being_written_is_refused_as_changed",object_being_written_is_refused_as_changed},
    {"renamed_data_before_compare_is_not_offered",renamed_data_before_compare_is_not_offered},
    {"renamed_data_after_preview_is_refused_by_its_stamp",renamed_data_after_preview_is_refused_by_its_stamp},
    {"module_rename_between_preview_and_apply_is_refused",module_rename_between_preview_and_apply_is_refused},
    {"a_name_that_is_not_utf8_leaves_only_its_object_alone",a_name_that_is_not_utf8_leaves_only_its_object_alone},
    {"same_static_name_in_two_objects",same_static_name_in_two_objects},{"target_in_another_object_or_a_library",target_in_another_object_or_a_library},
    {"owned_data_lists_relocations_your_object_proves",owned_data_lists_relocations_your_object_proves},
    {"owned_data_rows_follow_existing_records",owned_data_rows_follow_existing_records},
    {"owned_data_fixed_value_row_cannot_be_ticked",owned_data_fixed_value_row_cannot_be_ticked},
    {"owned_static_targets_follow_the_module",owned_static_targets_follow_the_module},
    {"owned_data_of_another_module_is_not_offered",owned_data_of_another_module_is_not_offered},
    {"renamed_target_is_a_number_then_a_proven_relocation",renamed_target_is_a_number_then_a_proven_relocation},
    {"masks_do_not_change_proof_rows",masks_do_not_change_proof_rows},{"only_symbol_route_lists_one_symbol",only_symbol_route_lists_one_symbol},
    {"proof_ticks_are_checked",proof_ticks_are_checked},{"proof_only_apply_is_one_undo_step",proof_only_apply_is_one_undo_step},
    {"two_names_at_one_place_list_each_relocation_once",two_names_at_one_place_list_each_relocation_once},
    {"overlapping_relocations_of_two_names_are_not_both_offered",overlapping_relocations_of_two_names_are_not_both_offered},
    {"a_name_that_does_not_agree_leaves_the_place_to_another",a_name_that_does_not_agree_leaves_the_place_to_another},
    {"real_literal_target_scores_in_the_full_mapping",real_literal_target_scores_in_the_full_mapping},
    {"unaligned_pointer_note_has_no_panel_sentence",unaligned_pointer_note_has_no_panel_sentence},
    {"struck_out_neighbour_neither_blocks_nor_lists",struck_out_neighbour_neither_blocks_nor_lists},
    {"no_target_with_a_fixed_value_cannot_be_ticked",no_target_with_a_fixed_value_cannot_be_ticked},
    {"give_target_undo_restores_the_record",give_target_undo_restores_the_record},
    {"symbol_and_relocation_ticks_mix",symbol_and_relocation_ticks_mix},
    {"owned_comdat_data_lists_its_relocations",owned_comdat_data_lists_its_relocations},
    {"owned_data_without_rows",owned_data_without_rows},
    {"proven_relocations_score_in_the_full_mapping",proven_relocations_score_in_the_full_mapping},
    {"owned_data_same_static_name_in_two_objects",owned_data_same_static_name_in_two_objects},{"disagreeing_pointer_to_a_static_outside_the_module",disagreeing_pointer_to_a_static_outside_the_module},{"a_moved_common_symbol_takes_its_filler",a_moved_common_symbol_takes_its_filler},
    {"owned_data_module_rename_between_preview_and_apply",owned_data_module_rename_between_preview_and_apply},
    {"relocation_rows_explain_other_records",relocation_rows_explain_other_records},
    {"score_drop_keeps_the_give_target_reason",score_drop_keeps_the_give_target_reason},
    {"relocation_rows_have_the_code_of_their_sentence",relocation_rows_have_the_code_of_their_sentence},
    {"overlap_with_a_symbol_of_the_preview_has_its_own_code",overlap_with_a_symbol_of_the_preview_has_its_own_code},
    {"layout_dropped_object_releases_its_claimed_bytes",layout_dropped_object_releases_its_claimed_bytes},
    {"layout_dropped_function_does_not_claim_bytes",layout_dropped_function_does_not_claim_bytes},
    {"recovery_checks_planned_code_allocation_kind",recovery_checks_planned_code_allocation_kind},
    {"recovery_does_not_create_an_unrecorded_code_edge",recovery_does_not_create_an_unrecorded_code_edge},
    {"overlap_recovery_requires_file_backing",overlap_recovery_requires_file_backing},
    {"dense_overlap_reason_work_scales",dense_overlap_reason_work_scales},
    {"stale_edited_ticks_cannot_take_over_a_fixed_record",stale_edited_ticks_cannot_take_over_a_fixed_record},
    {"empty_target_name_is_never_shown_empty",empty_target_name_is_never_shown_empty},
    {"count_only_preview_runs_no_score_trial",count_only_preview_runs_no_score_trial},
    {"replicated_copies_get_no_relocation_rows",replicated_copies_get_no_relocation_rows},
    {"emissions_are_not_ordinary",emissions_are_not_ordinary},
    {"folded_target_is_never_stored",folded_target_is_never_stored},{"left_alone",left_alone},{"promotion_oracle",promotion_oracle},{"unbound_and_legacy",unbound_and_legacy},{"seh_fields",seh_fields},{"recipe_scope",recipe_scope},{"borrowed_extent_does_not_change_other_objects",borrowed_extent_does_not_change_other_objects},{"created_modules_keep_scoped_edits",created_modules_keep_scoped_edits}});}

