#include "diffzilla/diff_settings.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "../src/project_read_access.hpp"
#include "../src/path_probe.hpp"

#include <functional>
#include <algorithm>
#include <iostream>
#include "test_case.hpp"

namespace {
using namespace diffzilla;
using ::diffzilla::test::require;
void unrelated_local_problem_does_not_refuse_a_safe_write()
{
    const std::string local = "# untouched\nunknown_key=true\n[criteria]\nname=false\n";
    const auto before = parse_diff_configuration({}, local);
    const auto after =
        with_diff_setting(before, {"rebuilt_root"}, std::string("objects"), DiffSettingsFile::ThisMachine);
    require(after.rebuilt_root() == "objects" && !after.preferences().name, "Safe local edit did not apply");
    require(after.local_text().find("# untouched\nunknown_key=true") != std::string::npos &&
                !after.local_problem().empty(),
            "Unrelated problem was erased or hidden");
}
void invalid_shared_mask_scalars_load_as_problems()
{
    for (const auto *bad : {"masks=3\n", "[masks]\nenabled=3\n", "[masks]\nconfirmation_bytes='bad'\n"})
    {
        const auto config =
            parse_diff_configuration({{"diff.toml", std::string("objects_folder='objects'\n") + bad}});
        require(config.rebuilt_root() == "objects" && !config.problems().empty(),
                "Invalid mask refused unrelated settings or had no problem");
        require(config.mask_policy() == DiffMaskPolicy{}, "Invalid mask scalar was applied");
    }
}
void nearest_path_ranks_more_than_eight_equal_basenames()
{
    Project p;
    for (unsigned n = 0; n < 40; ++n)
        p.modules.push_back(
            {"m" + std::to_string(n), "Object", "new/folder-" + std::to_string(n) + "/util.obj", {}});
    const auto c =
        parse_diff_configuration({{"diff.toml", "[objects.\"old/folder-39/util\"]\ncomplete=true\n"}});
    const auto resolved = resolved_object_settings(c, detail::ProjectReadAccess::borrow(p));
    require(resolved->problems.size() == 1 &&
                resolved->problems[0].message.find("new/folder-39/util.obj") != std::string::npos,
            "Nearest path missed the closest parent suffix beyond eight equal basenames");
    require(resolved->nearest_paths_examined <= 8, "Nearest path exceeded the bounded distance work");
}
void refuses(const DiffConfiguration::Files& files)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { (void)parse_diff_configuration(files); }
    catch (const ValidationError&) { return; }
    for (const auto& [path, text] : files) std::cerr << path << ": " << text << '\n';
    throw std::runtime_error("Invalid diff configuration accepted");
}
void check_ignored_problem(const DiffConfiguration& c,unsigned probes, const DiffMaskRules& expected_rules = {})
{
    require(!c.problem().empty(), "Invalid setting lacked a problem");
    require(c.build_commands().empty() && c.library_paths().empty(),"A refused command or library path was applied");
    require(c.source_root().empty() && c.rebuilt_root().empty() && c.original().empty() && c.linked()==DiffLinkedSettings{} && c.mask_rules()==expected_rules && c.preferences().name && c.preferences().storage && c.preferences().type && c.preferences().addend && c.preferences().relax_externals && !c.preferences().mapped_address && !c.preferences().data_value && c.preferences().padding=="ignore","A refused setting was applied");
    for(const auto& [key,value]:c.units()){(void)key;require(value.object_path.empty() && value.source_path.empty() && value.type_pdb_path.empty() && !value.complete,"A refused object setting was applied");}
    require(probes==0,"A refused setting was probed");
}
void problem_oracle_rejects_retained_values_and_probes()
{
    const auto retained=parse_diff_configuration({{"diff.toml","source_folder='kept'\nunknown_key=true\n"}});
    require(retained.source_root()=="kept" && retained.problems().size()==1,"Negative fixture must retain kept with one unrelated problem");
    std::string value_error;try{check_ignored_problem(retained,0);}catch(const std::runtime_error& e){const std::string full=e.what();const auto prefix=full.find("): ");value_error=prefix==full.npos?full:full.substr(prefix+3);}
    require(value_error=="A refused setting was applied","Problem checks must reject retained values with their literal reason");
    const auto retained_mask = parse_diff_configuration({{"diff.toml", "unknown_key=true\n[masks.rules]\ndebug_data=true\n"}});
    value_error.clear();
    try { check_ignored_problem(retained_mask, 0); }
    catch (const std::runtime_error& e) { const std::string full=e.what(); const auto prefix=full.find("): "); value_error=prefix==full.npos?full:full.substr(prefix+3); }
    require(value_error == "A refused setting was applied", "Default problem checks accepted a retained mask flag");
    const auto ignored=parse_diff_configuration({{"diff.toml","unknown_key=true\n"}});
    std::string probe_error;try{check_ignored_problem(ignored,1);}catch(const std::runtime_error& e){const std::string full=e.what();const auto prefix=full.find("): ");probe_error=prefix==full.npos?full:full.substr(prefix+3);}
    require(probe_error=="A refused setting was probed","Problem checks must reject one probe with their literal reason");
}
void loads_problem(const DiffConfiguration::Files& files, const DiffMaskRules& expected_rules = {})
{
    static std::atomic<unsigned> probes;probes=0;
    detail::path_probe_observer=+[](const std::filesystem::path&){++probes;};
    struct Reset{~Reset(){detail::path_probe_observer=nullptr;}}reset;
    const auto c=parse_diff_configuration(files);
    check_ignored_problem(c,probes.load(),expected_rules);
}
void renamed_key_typo_and_legacy_name()
{
    const auto c=parse_diff_configuration({{"diff.toml","schema_version=1\nobjects_foler='new'\nrebuilt_root='old'\n"}});
    require(c.rebuilt_root()=="old" && c.problems().size()==2, "Typo and its existing old spelling were not both reported");
    require(c.problem().find("line 2")!=std::string::npos && c.problem().find("line 3")!=std::string::npos, "Related key lines were lost");
}
void library_paths_load_without_probes()
{
    const auto c=parse_diff_configuration({{"diff.toml","schema_version=2\nobjects_folder='obj'\nlibrary_paths=['vendor/one.lib','../libraries']\n"}},
        "schema_version=2\nlibrary_paths=['D:/synthetic/vendor.lib']\n");
    require(c.problem().empty() && c.local_problem().empty() && c.rebuilt_root()=="obj", "Library path list was not read by the settings loader");
    require(c.library_paths().size()==1 && c.library_paths().front()=="D:/synthetic/vendor.lib" && c.library_path_sources().front().file==".local/diff.toml" && c.library_path_sources().front().line==2,"Local list did not replace Shared as a whole with its source");
    const auto empty=parse_diff_configuration(c.files(),"library_paths=[]\n");
    require(empty.library_paths().empty() && empty.digest()!=c.digest() && empty.comparison_digest()==c.comparison_digest(),"Library-only edit invalidated unrelated comparisons");
    const auto bad=parse_diff_configuration({{"diff.toml","objects_folder='obj'\nlibrary_paths=[\n'//synthetic/share/lib',\n'//?/bad',\n'bad//path',\n'valid.lib']\n"}});
    require(bad.library_paths().size()==1 && bad.problems().size()==3 && bad.problems()[0].line==3 && bad.problems()[2].line==5,"Bad library paths were not ignored individually with their lines");

}
void rename_keeps_malformed_local_text() {
    const auto c=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.old]\ncomplete=true\n"}},"[broken");
    const auto changed=rekey_diff_object_settings(c,"old.obj","new.obj",{});
    require(changed.units().contains("new") && changed.local_text()==c.local_text() && !changed.local_problem().empty(),"Rename repaired or refused malformed This machine text");
}
void object_setting_rekey_keeps_ids_and_moves_bare_path_keys()
{
    const std::vector<StableId> ids{"cube"};const std::vector<std::string> keys{"cube"};
    const auto legacy=parse_diff_configuration({{"diff.toml","schema_version=1\n[units.cube]\ncomplete=true\n"}});
    require(rekey_diff_object_settings(legacy,"cube.obj","changed.obj",ids,keys).files()==legacy.files(),"Rename changed an ID key");
    const auto path=parse_diff_configuration({{"diff.toml","# object\nschema_version=2\n[objects.cube] # keep\ncomplete=true\n"}});
    const auto moved=rekey_diff_object_settings(path,"folder/cube.obj","moved/changed.obj",ids,keys);
    require(moved.units().contains("moved/changed") && moved.files().at("diff.toml").find("# keep")!=std::string::npos,
        "Rename left a bare object path key behind");
}
void object_setting_writers_keep_keys()
{
    const auto seed=with_diff_object_entry({},"folder/new.obj",DiffSettingsFile::Shared);
    const auto edited=with_diff_unit_complete(seed,object_settings_path_key("folder/new.obj"),true);
    require(edited.units().contains("folder/new") && edited.units().at("folder/new").complete
        && edited.files().at("diff.toml").find("[objects.")!=std::string::npos,"New object setting was not keyed by path in objects");
    const std::string bytes="schema_version=1\n[units.legacy] # keep ID\nsource_path='source.cpp'\n";
    const auto legacy=with_diff_unit_complete(parse_diff_configuration({{"diff.toml",bytes}}),"legacy",true);
    require(legacy.units().at("legacy").complete && legacy.files().at("diff.toml").find("[units.legacy] # keep ID")!=std::string::npos,
        "Editing an ID key changed its spelling or comments");
}
void object_path_keys_and_id_precedence()
{
    Project p;p.modules={{"one-id","One","a/one.obj",{}},{"two-id","Two","b/two.obj",{}}};
    auto c=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"A/ONE.OBJ\"]\nsource='one.cpp'\n[objects.\"b/two\"]\ncomplete=true\n"}});
    auto result=resolved_object_settings(c,detail::ProjectReadAccess::borrow(p));
    require(result->units.contains("one-id") && result->units.at("one-id").source_path=="one.cpp"
        && result->units.at("two-id").complete && result->problems.empty(),"Object paths did not resolve with or without extension and case");
    c=parse_diff_configuration({{"diff.toml","schema_version=2\n[units.one-id]\nsource_path='old.cpp'\n[objects.\"a/one\"]\nsource='new.cpp'\n"}});
    result=resolved_object_settings(c,detail::ProjectReadAccess::borrow(p));
    require(result->units.at("one-id").source_path=="new.cpp" && result->problems.size()==1
        && result->problems[0].line==2 && result->problems[0].message.find("ID")!=std::string::npos,
        "Path settings did not win with the ignored ID key reported");
}
void ambiguous_object_names_apply_to_neither_file()
{
    Project p;p.modules={{"first","First","a/same.obj",{}},{"second","Second","b/same.obj",{}}};
    const auto bare=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.same]\ncomplete=true\n"}});
    auto result=resolved_object_settings(bare,detail::ProjectReadAccess::borrow(p));
    require(result->units.empty() && result->problems.size()==1 && result->problems[0].message.find("2 files")!=std::string::npos,
        "A bare filename silently claimed one of two objects");
    const auto full=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"a/same\"]\npath='first.obj'\n[objects.\"b/same\"]\npath='second.obj'\n"}});
    result=resolved_object_settings(full,detail::ProjectReadAccess::borrow(p));
    require(result->problems.empty() && result->units.at("first").object_path=="first.obj" && result->units.at("second").object_path=="second.obj",
        "Full paths did not select their own objects");
    const auto claims=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"a/same\"]\npath='claimed.obj'\n[objects.\"b/same\"]\npath='claimed.obj'\n"}});
    result=resolved_object_settings(claims,detail::ProjectReadAccess::borrow(p));
    require(result->units.empty() && result->conflicting_units.size()==2 && result->problems.size()==2,"Two objects silently claimed one read path");
}
void moved_object_key_is_reported_with_nearest_path()
{
    Project p;p.modules={{"cube","Cube","folder/cube-moved.obj",{}}};
    const auto c=parse_diff_configuration({{"diff.toml","# object\nschema_version=2\n[objects.\"folder/cube\"]\ncomplete=true\n"}});
    const auto result=resolved_object_settings(c,detail::ProjectReadAccess::borrow(p));
    require(result->units.empty() && result->problems.size()==1 && result->problems[0].line==3
        && result->problems[0].message.find("folder/cube-moved.obj")!=std::string::npos,"Unmatched object key lost its line or nearest path");
}
void object_settings_index_work_at_two_sizes()
{
    for(const std::size_t count:{300u,30000u}) {
        Project p;for(std::size_t i=0;i<count;++i)p.modules.push_back({"m"+std::to_string(i),"Object "+std::to_string(i),"folder/object-"+std::to_string(i)+".obj",{}});
        const auto last=std::to_string(count-1);
        const auto c=parse_diff_configuration({{"diff.toml","schema_version=2\n[objects.\"folder/object-"+last+"\"]\ncomplete=true\n"}});
        const auto result=resolved_object_settings(c,detail::ProjectReadAccess::borrow(p));
        require(result->units.contains("m"+last) && result->units.at("m"+last).complete && result->objects_indexed==count
            && result->keys_looked_up==1 && result->nearest_paths_examined==0,"Object path lookup scanned the project per key");
        std::cout<<"settings_scale objects="<<count<<" indexed="<<result->objects_indexed<<" keys="<<result->keys_looked_up<<" nearest="<<result->nearest_paths_examined<<'\n';
    }
}
void scalar_insert_remove_and_version()
{
    const std::string bytes="# keep\nschema_version=1\nsource_root='src' # source note\n";
    const auto local=parse_diff_configuration({},bytes);
    const auto removed=with_diff_build_paths(local,{{},{},{},{},{}},DiffSettingsFile::ThisMachine);
    require(removed.local_text()=="# keep\nschema_version=1\n# source note\n", "Last local scalar removal lost comments");
    const auto c=parse_diff_configuration({{"diff.toml",bytes}});
    auto prefs=c.preferences();prefs.name=false;prefs.type=false;
    const auto several=with_diff_preferences(c,prefs);
    require(several.files().at("diff.toml").starts_with(bytes) && !several.preferences().name && !several.preferences().type && several.problem().empty(),
        "Adding scalar fields rewrote the existing text");
    const auto fresh=with_diff_build_paths(parse_diff_configuration({{"diff.toml","# roots\nschema_version=1\n"}}),{"src","obj",{},{},{}});
    auto text=fresh.files().at("diff.toml");std::erase_if(text,[](char c){return c==' ' || c=='\t';});
    require(text.starts_with("#roots\nschema_version=2\n") && text.find("objects_folder")!=text.npos && text.find("source_folder")!=text.npos,
        "New spelling did not raise the version while keeping comments");
    const auto hash=parse_diff_configuration({{"diff.toml","schema_version=1\nsource_root='src#old' # keep this\n"}});
    const auto changed=with_diff_build_paths(hash,{"src#new",{},{},{},{}});
    require(changed.problem().empty() && changed.files().at("diff.toml").find("# keep this")!=std::string::npos,
        "A hash in a path was mistaken for a removed comment");
}
void structural_rewrite_is_reported()
{
    const auto c=parse_diff_configuration({{"diff.toml","# command note\nschema_version=1\n"}});
    const auto changed=with_diff_build_command(c,"all",{"tool",{"one","two"},"."});
    require(changed.problem().find("comments")!=std::string::npos && changed.problem().find("Undo")!=std::string::npos,
        "Structural rewrite removed comments without a problem");
}
void standalone_object_lookup_keeps_key_namespaces() {
    const auto path=parse_diff_configuration({{"diff.toml","[objects.cube]\ncomplete=true\n"}});
    require(!settings_for_object(path,"cube","other.obj"),"A path key was applied as another object's ID");
    require(settings_for_object(path,"other","cube.obj")->complete,"An explicit path key did not select its object");
    const auto legacy=parse_diff_configuration({{"diff.toml","[units.cube]\ncomplete=true\n"}});
    require(settings_for_object(legacy,"cube","other.obj")->complete,"An existing ID key was not kept");
    require(!settings_for_object(legacy,"other","cube.obj"),"A legacy ID was guessed to be another object's path");
}
void rename_does_not_move_other_files_libraries() {
    const auto c=parse_diff_configuration({{"diff.toml","objects_folder='objects'\nlibrary_paths=['objects/game/vendor.lib','objects/game','objects/game/a.obj']\n"}},"library_paths=['objects/game/local.lib','objects/game/a.obj']\n");
    const auto changed=rekey_diff_object_settings(c,"game/a.obj","engine/a.obj",{},{},std::filesystem::path("synthetic-project"));
    require(std::ranges::equal(parse_diff_configuration(changed.files()).library_paths(),std::vector<std::string>{"objects/game/vendor.lib","objects/game","objects/engine/a.obj"}),"Rename moved another file or folder in Shared");
    require(std::ranges::equal(changed.library_paths(),std::vector<std::string>{"objects/game/local.lib","objects/engine/a.obj"}),"Rename moved another file in This machine");
}
void build_prefix_typos_load_without_dropping_valid_settings() {
    for(const std::string typo:{"build_dir='out'\n","[builds]\ncommand='tool'\n","[buildd]\ncommand='tool'\n"}) {
        const auto bytes=std::string("source_folder='src'\n")+typo+"[masks]\nenabled=false\n";
        const auto c=parse_diff_configuration({{"diff.toml",bytes}});
        require(c.source_root()=="src" && !c.mask_policy().enabled && c.problems().size()==1,"Build-prefix typo refused the file or changed valid masks");
        const auto local=parse_diff_configuration({{"diff.toml","[build.all]\nprogram='tool'\narguments=[]\n"}},bytes);
        require(local.source_root()=="src" && !local.mask_policy().enabled && local.build_commands().size()==1 && local.problems().size()==1,"Build-prefix typo dropped valid This machine settings or commands");
    }
}
void outside_comment_edits_have_no_writer_notice() {
    const auto before=parse_diff_configuration({{"diff.toml","# Shared note\nsource_folder='src'\n"}},"# Local note\nobjects_folder='objects'\n");
    const auto refreshed=parse_diff_configuration({{"diff.toml","source_folder='src'\n"}},"objects_folder='objects'\n",nullptr,&before);
    require(refreshed.problems().empty() && refreshed.problem().empty() && refreshed.local_problem().empty(),"An outside edit claimed that Undo could restore its comments");
    require(refreshed.source_root()=="src" && refreshed.rebuilt_root()=="objects","Outside comment edit changed effective paths");
}
void setting_problems_use_the_written_key() {
    const auto c=parse_diff_configuration({{"diff.toml","objects_folder=3\n[linked]\nexe=1\n[objects.x]\nsource=1\npth='a.obj'\n"}});
    require(c.problems().size()==4,"Wrong number of source-spelling problems");
    const std::vector<std::pair<std::size_t,std::string>> expected={{1,"objects_folder: Enter text from 1 to 4096 bytes."},{3,"linked.exe: Enter text from 1 to 4096 bytes."},{5,"objects.x.source: Enter text from 1 to 4096 bytes."},{6,"objects.x.pth: no setting named pth. Did you mean path?"}};
    for(const auto& [line,message]:expected)require(std::ranges::any_of(c.problems(),[&](const auto& p){return p.line==line && p.message==message;}),"Problem did not name the key as written with its literal message and line");
    const auto local=parse_diff_configuration({},"# first\n# second\nschema_version=99\n");
    require(local.problems().size()==1 && local.problems()[0].line==3 && local.problems()[0].message=="schema_version: unsupported version","Version problem must name schema_version at line 3");

}
void conflicting_object_problems_name_each_written_key() {
    Project p;p.modules={{"first","First","a/first.obj",{}}};
    const auto config=parse_diff_configuration({{"diff.toml","# keys\n[objects.\"a/first\"]\ncomplete=true\n[objects.\"a/first.obj\"]\nsource='first.cpp'\n"}});
    const auto result=resolved_object_settings(config,detail::ProjectReadAccess::borrow(p));
    require(result->units.empty() && result->problems.size()==2,"Conflicting keys must be ignored and produce exactly two problems");
    require(result->problems[0].line==2 && result->problems[0].message=="Object key a/first: Several settings keys claim the same object. Use one object path key.","The first problem must name a/first at line 2");
    require(result->problems[1].line==4 && result->problems[1].message=="Object key a/first.obj: Several settings keys claim the same object. Use one object path key.","The second problem must name a/first.obj at line 4");
    p.modules.push_back({"second","Second","b/second.obj",{}});
    const auto shared=parse_diff_configuration({{"diff.toml","# paths\n[objects.\"a/first\"]\npath='shared.obj'\n[objects.\"b/second\"]\npath='shared.obj'\n"}});
    const auto conflict=resolved_object_settings(shared,detail::ProjectReadAccess::borrow(p));
    require(conflict->units.empty() && conflict->conflicting_units.size()==2 && conflict->problems.size()==2,"Both read-path claims must be ignored with exactly two problems");
    require(conflict->problems[0].line==2 && conflict->problems[0].message=="Object key a/first: Several objects claim shared.obj. Choose a different path for each object.","The first read-path problem must name a/first at line 2");
    require(conflict->problems[1].line==4 && conflict->problems[1].message=="Object key b/second: Several objects claim shared.obj. Choose a different path for each object.","The second read-path problem must name b/second at line 4");
}
void stale_object_suggestions_use_a_bounded_index() {
    for(const auto [count,stale]:{std::pair{300u,10u},std::pair{30000u,1000u}}) {
        Project p;for(unsigned i=0;i<count;++i)p.modules.push_back({"m"+std::to_string(i),"Object "+std::to_string(i),"new/object-"+std::to_string(i)+".obj",{}});
        std::string text;for(unsigned i=0;i<stale;++i)text+="[objects.\"old/object-"+std::to_string(i)+"\"]\ncomplete=true\n";
        const auto c=parse_diff_configuration({{"diff.toml",text}});const auto resolved=resolved_object_settings(c,detail::ProjectReadAccess::borrow(p));
        require(resolved->units.empty() && resolved->problems.size()==stale && resolved->nearest_paths_examined==stale,"Stale keys scanned all object paths instead of their indexed basename");
        require(resolved->problems.front().message=="No object matches old/object-0. Nearest object path: new/object-0.obj.","Bounded lookup changed the nearest path");
        std::cout<<"stale_settings objects="<<count<<" keys="<<stale<<" nearest="<<resolved->nearest_paths_examined<<'\n';
    }
}
void nonempty_object_settings_keep_no_project_snapshot() {
    std::weak_ptr<const Project> released;
    {
        auto project=std::make_shared<Project>();project->modules={{"unit","Unit","unit.obj",{}}};released=project;
        const auto view=detail::ProjectReadAccess::retain(detail::ProjectReadAccess::revision(project));
        const auto c=parse_diff_configuration({{"diff.toml","[objects.unit]\ncomplete=true\n"}});
        require(resolved_object_settings(c,view)->units.at("unit").complete,"Nonempty settings lost their value");
    }
    require(released.expired(),"Object settings cache retained a complete project revision");
}
void root_object_rekey_keeps_qualified_path() {
    Project p;p.modules={{"root","Root","new.obj",{}},{"nested","Nested","folder/new.obj",{}}};
    const std::string bytes="# root\r\n[objects.\"./old.obj\"] # exact root path\r\ncomplete=true\r\n";
    const auto c=parse_diff_configuration({{"diff.toml",bytes}});
    const auto changed=rekey_diff_object_settings(c,"old.obj","new.obj",{});
    const auto resolved=resolved_object_settings(changed,detail::ProjectReadAccess::borrow(p));
    require(resolved->units.contains("root") && !resolved->units.contains("nested") && resolved->problems.empty(),"Rename turned a qualified root path into an ambiguous basename");
    auto expected=bytes;expected.replace(expected.find("./old.obj"),9,"./new.obj");
    require(changed.files().at("diff.toml")==expected,"Rename changed the qualified path's format");
}
void object_key_namespaces_keep_layers_separate() {
    Project p;p.modules={{"cube","First","other.obj",{}},{"other","Second","cube.obj",{}}};
    const auto view=detail::ProjectReadAccess::borrow(p);
    auto c=parse_diff_configuration({{"diff.toml","[units.cube]\nsource_path='id.cpp'\n"}},"[objects.cube]\ncomplete=true\n");
    auto resolved=resolved_object_settings(c,view);
    require(!resolved->units.contains("cube") && resolved->units.at("other").complete && resolved->units.at("other").source_path.empty(),"An ID value leaked into a different object's path entry");
    require(settings_for_object(c,"other","cube.obj")->source_path.empty(),"Standalone lookup merged different key namespaces");
    c=parse_diff_configuration({{"diff.toml","[objects.cube]\nsource='path.cpp'\ncomplete=false\n"}},"[units.cube]\ncomplete=true\n");
    resolved=resolved_object_settings(c,view);
    require(!resolved->units.at("other").complete && resolved->units.at("other").source_path=="path.cpp" && !resolved->problems.empty(),"A Local ID entry overrode a different object's Shared path entry");
    for(const auto local:{"schema_version=99\n[objects.cube]\ncomplete=true\n","[objects]\ncube=7\n"}) {
        c=parse_diff_configuration({{"diff.toml","[units.cube]\ncomplete=true\n"}},local);
        resolved=resolved_object_settings(c,view);
        require(resolved->units.contains("cube") && !resolved->units.contains("other"),"An ignored Local entry changed an active ID into another object's path");
    }
}
void empty_object_settings_keep_no_project_snapshot() {
    std::weak_ptr<const Project> released;
    {
        auto project=std::make_shared<Project>();project->modules={{"unit","Unit","unit.obj",{}}};released=project;
        const auto view=detail::ProjectReadAccess::retain(detail::ProjectReadAccess::revision(project));
        require(resolved_object_settings({},view)->units.empty(),"Empty settings invented an object override");
    }
    require(released.expired(),"Empty object settings retained the complete project snapshot");
}
void library_rekey_keeps_parent_components() {
    const auto c=parse_diff_configuration({{"diff.toml","objects_folder='objects'\nlibrary_paths=['other/../objects/fixture/vendor.lib','objects/fixture/nested/../vendor.lib','objects/fixture/vendor.lib']\n"}});
    const auto moved=rekey_diff_object_settings(c,"fixture/main.obj","shifted/main.obj",{},{},std::filesystem::path("synthetic-project"));
    require(moved.library_paths()[0]==c.library_paths()[0] && moved.library_paths()[1]==c.library_paths()[1] && moved.library_paths()[2]=="objects/fixture/vendor.lib","Rename collapsed a parent component or changed a different library");
    const auto ordered=parse_diff_configuration({{"diff.toml","objects_folder='first/../objects'\nlibrary_paths=['first/../objects/fixture/vendor.lib']\n"}});
    const auto same_parent=rekey_diff_object_settings(ordered,"fixture/main.obj","shifted/main.obj",{},{},std::filesystem::path("synthetic-project"));
    require(same_parent.library_paths().front()=="first/../objects/fixture/vendor.lib","Rename changed the order used to resolve the library path");
}
void mixed_line_endings_survive_scalar_edits() {
    const std::string bytes="\xef\xbb\xbf# keep LF\nschema_version=1\r\n[criteria]\nname=true # keep CRLF\r\nstorage=true\n";
    auto c=parse_diff_configuration({{"diff.toml",bytes}});auto prefs=c.preferences();prefs.name=false;
    auto expected=bytes;expected.replace(expected.find("name=true"),9,"name=false");
    require(with_diff_preferences(c,prefs).files().at("diff.toml")==expected,"Scalar edit changed an untouched line ending");
    c=parse_diff_configuration({},bytes);require(with_diff_preferences(c,prefs,DiffSettingsFile::ThisMachine).local_text()==expected,"Local scalar edit changed an untouched line ending");
}
void scalar_text_survives()
{
    const std::string bytes = "\xef\xbb\xbf# roots\r\nschema_version = 1\r\nsource_folder = 'src' # source note\r\nobjects_folder = 'obj'\r\n[criteria] # compare\r\nstorage = true # keep this\r\nname = true # name note\r\n";
    auto c = parse_diff_configuration({{"diff.toml", bytes}});
    auto p = c.preferences(); p.name = false;
    const auto edited = with_diff_preferences(c, p);
    auto expected = bytes; expected.replace(expected.find("name = true"), 11, "name = false");
    require(edited.files().at("diff.toml") == expected, "Scalar write lost comments, order, BOM, CRLF or version");
    const auto paths = with_diff_build_paths(c, {"code", "obj", {}, {}, {}});
    auto path_expected=bytes; path_expected.replace(path_expected.find("'src'"), 5, "'code'");
    require(paths.files().at("diff.toml") == path_expected, "Path scalar changed its spelling or format");
    const auto machine=parse_diff_configuration({},bytes);
    require(with_diff_build_paths(machine,{"code","obj",{},{},{}},DiffSettingsFile::ThisMachine).local_text()==path_expected,
        "Local scalar write changed the format");
    require(with_diff_preferences(c, c.preferences()) == c, "No-op write changed bytes");
}
void hand_settings()
{
    const std::string bytes = "# kept\nschema_version=1\nobjects_folder='obj'\nobjcts='elsewhere'\nsource_folder='src'\n[objects.\"nested/a\"]\npath='other/a.obj'\n[linked]\nexe='app.exe'\nmap='app.map'\n";
    const auto c = parse_diff_configuration({{"diff.toml", bytes}});
    require(c.rebuilt_root() == "obj" && c.source_root() == "src" && c.linked().image_path == "app.exe"
        && c.units().at("nested/a").object_path == "other/a.obj", "New settings names did not load");
    require(c.problem().find("line 4") != std::string::npos && c.problem().find("objcts") != std::string::npos
        && c.problem().find("objects_folder") != std::string::npos, "Source region or nearest setting missing");
    require(c.files().at("diff.toml") == bytes, "Loading changed spelling or version");
    const auto changed = with_diff_build_paths(c, {"code", "out", {}, {}, {}});
    require(changed.source_root()=="code" && changed.rebuilt_root()=="out"
        && changed.files().at("diff.toml").find("objects_folder")!=std::string::npos
        && changed.files().at("diff.toml").find("rebuilt_root")==std::string::npos, "Writing lost new spelling");
    auto prefs=c.preferences();prefs.name=false;
    const auto v2=with_diff_preferences(parse_diff_configuration({{"diff.toml","schema_version=2\n"}}),prefs);
    auto version_text=v2.files().at("diff.toml"); std::erase_if(version_text,[](char c){return c==' ' || c=='\t';});
    require(version_text.find("schema_version=2")!=std::string::npos, "Writer downgraded schema 2");
    const auto both = parse_diff_configuration({{"diff.toml", "schema_version=2\nobjects_folder='new'\nrebuilt_root='old'\nobjects_foler='typo'\n"}});
    require(!both.problem().empty() && both.rebuilt_root() == "new", "Both spellings did not report with new spelling winning");
    require(parse_diff_configuration({{"diff.toml", "source_folder='src'\n"}}).source_root() == "src", "Missing schema did not load");
    const auto partial = parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root=3\nrebuilt_root='obj'\n"}});
    require(!partial.problem().empty() && partial.rebuilt_root() == "obj", "Bad value refused valid settings");
}
void settings_paths()
{
    for (const auto* value : {"C:/source", "/source", "some/path/", "G:\\", "C:\\source\\tree"}) {
        const std::string bytes = std::string("schema_version=1\nsource_root='") + value + "'\n";
        const auto config = parse_diff_configuration({{"diff.toml", bytes}});
        require(config.files().at("diff.toml") == bytes, "Reading changed path spelling");
    }
    require(parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root='G:\\'\n"}}).source_root() == "G:/",
        "Drive root lost its separator");
    for (const auto* value : {"some//path", "../NUL/file", "D:foo", "//./COM1", "//?/x", "/??/x", "//host/share/x"}) {
        const std::string bytes = std::string("schema_version=1\nsource_root='") + value + "'\n";
        loads_problem({{"diff.toml", bytes}});
    }
    const auto local = parse_diff_configuration({}, "schema_version=1\nrebuilt_root='\\\\host\\share\\out'\n");
    require(local.local_problem().empty() && local.rebuilt_root() == "//host/share/out", "Local network path refused");
    for (const auto* value : {"some//path", "../NUL/file", "D:foo", "//./COM1", "//?/x", "/??/x", "//host", R"(\\.\COM1)", R"(\\?\C:\objects)", R"(/\?\C:/objects)", "NUL .txt", "CONIN$", "file:stream", "folder/COM\xc2\xb9.txt"}) {
        const auto bytes = std::string("schema_version=1\nsource_root='") + value + "'\n";
        const auto bad = parse_diff_configuration({}, bytes);
        require(bad.source_root().empty() && bad.local_problem().find(".local/diff.toml") != std::string::npos &&
            bad.local_problem().find("source_root") != std::string::npos && bad.local_problem().find("write") != std::string::npos,
            "Local path refusal did not name its file, key and replacement");
        bool refused = false;
        try { (void)with_diff_build_paths({}, {value, {}, {}, {}, {}}, DiffSettingsFile::ThisMachine); }
        catch (const ValidationError& error) {
            const std::string message = error.what();
            refused = message.find(".local/diff.toml") != message.npos && message.find("source_root") != message.npos && message.find("write") != message.npos;
        }
        require(refused, "Local path writer did not explain its refusal");
    }
    const auto invisible = parse_diff_configuration({}, "schema_version=1\nsource_root='folder\xe2\x80\xae/file'\n");
    require(!invisible.local_problem().empty() && invisible.source_root().empty(), "Invisible path character accepted");
}
void resolve_paths()
{
    namespace fs = std::filesystem;
#ifdef _WIN32
    const fs::path base = "D:/synthetic/project";
    require(resolve_settings_path(base, "G:\\") == fs::path("G:/"), "Drive root was rebased");
    require(resolve_settings_path(base, "E:\\objects\\unit.obj") == fs::path("E:/objects/unit.obj"), "Absolute path was rebased");
    bool refused = false;
    try { (void)resolve_settings_path(base, "/objects"); } catch (const ValidationError&) { refused = true; }
    require(refused, "Windows drive-less root was resolved");
#else
    const fs::path base = "/synthetic/project";
    require(resolve_settings_path(base, "/objects") == fs::path("/objects"), "Absolute path was rebased");
#endif
    require(resolve_settings_path(base, "links/../objects") == base / "links/../objects", "Resolver collapsed dot parts");
    require(resolve_settings_path(base, "some\\path\\") == base / "some/path", "Resolver kept backslashes or a trailing slash");
    require(resolve_settings_path(base, "") == base, "Empty setting changed its base");
    require(resolve_settings_path(base, "//synthetic/share/object.obj") == fs::path("//synthetic/share/object.obj"), "Network root was rebased");
}
void local_network_paths_survive_other_writers()
{
    const auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\n"}},
        "schema_version=1\nrebuilt_root='//synthetic/share/objects'\n[build.all]\nprogram='tool'\narguments=[]\n");
    auto prefs = config.preferences(); prefs.name = false;
    const auto preferences = with_diff_preferences(config, prefs, DiffSettingsFile::ThisMachine);
    const auto command = with_diff_build_command(config, "unit", {"//synthetic/share/tools/compiler.exe", {}, "//synthetic/share/work"}, DiffSettingsFile::ThisMachine);
    const auto removed = without_diff_build_command(config, "all", DiffSettingsFile::ThisMachine);
    for (const auto* changed : {&preferences, &command, &removed})
        require(changed->local_problem().empty() && changed->rebuilt_root() == config.rebuilt_root() && changed->files() == config.files(),
            "A local writer reinterpreted its network path as Shared");
    require(!preferences.preferences().name && command.build_commands().contains("unit") && removed.build_commands().empty(),
        "A local writer did not apply its edit");
}
void local_writers_keep_untouched_keys_shared()
{
    const auto c = parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root='src'\nrebuilt_root='obj'\n[units.u]\nobject_path='u.obj'\nsource_path='u.cpp'\n[linked]\nimage_path='image.exe'\nmap_path='image.map'\n[criteria]\nname=false\n"}});
    const auto paths = with_diff_build_paths(c, {c.source_root(), "mine", "u", "u.obj", "u.cpp"}, DiffSettingsFile::ThisMachine);
    require(paths.origin("source_root") == DiffSettingsFile::Shared && paths.origin("units.u.object_path") == DiffSettingsFile::Shared,
        "Objects-folder-only edit copied untouched Shared paths");
    auto linked = c.linked(); linked.map_path = "mine.map";
    const auto links = with_diff_linked_paths(c, linked, DiffSettingsFile::ThisMachine);
    require(links.origin("linked.image_path") == DiffSettingsFile::Shared, "Linked writer copied untouched image");
    auto prefs = c.preferences(); prefs.type = false;
    const auto preferences = with_diff_preferences(c, prefs, DiffSettingsFile::ThisMachine);
    require(preferences.origin("criteria.name") == DiffSettingsFile::Shared && preferences.origin("padding") == DiffSettingsFile::Shared,
        "Preference writer copied untouched Shared values");
    auto shared = c.files(); shared["diff.toml"] = "schema_version=1\nsource_root='code'\nrebuilt_root='obj'\n[units.u]\nobject_path='new.obj'\nsource_path='new.cpp'\n[linked]\nimage_path='new.exe'\n[criteria]\nname=true\n";
    const auto later = parse_diff_configuration(shared, paths.local_text());
    require(later.source_root() == "code" && later.units().at("u").object_path == "new.obj" && later.rebuilt_root() == "mine",
        "Untouched Shared changes stopped taking effect on this machine");
    require(parse_diff_configuration(shared, links.local_text()).linked().image_path == "new.exe", "Untouched Shared image was shadowed");
    require(parse_diff_configuration(shared, preferences.local_text()).preferences().name, "Untouched Shared criterion was shadowed");
}
void shared_command_writer_refuses_network_paths()
{
    for (const auto* key : {"program", "directory"}) {
        DiffBuildCommand command{"tool", {}, "."};
        (std::string_view(key) == "program" ? command.program : command.directory) = "//synthetic/share/tool";
        bool refused = false;
        try { (void)with_diff_build_command({}, "all", command); }
        catch (const ValidationError& error) {
            const std::string message = error.what();
            refused = message.find("diff.toml") != message.npos && message.find(std::string("build.all.") + key) != message.npos
                && message.find(".local/diff.toml") != message.npos;
        }
        require(refused, "Shared command accepted network path or did not name file, key and replacement");
        require(with_diff_build_command({}, "all", command, DiffSettingsFile::ThisMachine).problem().empty(), "Local command refused network path");
    }
}
void shared_path_edits_keep_unchanged_absolute_values()
{
    const auto c = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='C:/synthetic/objects'\nsource_root='src'\n"}});
    require(with_diff_build_paths(c, {"src", c.rebuilt_root(), {}, {}, {}}) == c, "Unchanged Shared absolute path was refused");
    const auto changed = with_diff_build_paths(c, {"code", c.rebuilt_root(), {}, {}, {}});
    require(changed.source_root() == "code" && changed.rebuilt_root() == c.rebuilt_root(), "Unchanged Shared absolute path blocked another key");
}
void local_mask_edits_keep_untouched_keys_shared()
{
    DiffMaskRules rules; rules.enabled[0] = true;
    const auto c = with_diff_mask_policy(with_diff_mask_rules({}, rules), {false, 8192});
    const auto policy = with_diff_mask_policy(c, {true, 8192}, DiffSettingsFile::ThisMachine);
    require(policy.origin("masks.confirmation_bytes") == DiffSettingsFile::Shared, "Local mask edit copied Shared confirmation size");
    auto changed = rules; changed.enabled[1] = true;
    const auto result = with_diff_mask_rules(c, changed, DiffSettingsFile::ThisMachine);
    const auto key = "masks.rules." + std::string(diff_mask_rule_name(static_cast<DiffMaskRule>(0)));
    require(result.origin(key) == DiffSettingsFile::Shared, "Local rule edit copied untouched Shared rule");
    auto shared = with_diff_mask_policy(c, {false, 4096});
    rules.enabled[0] = false;
    shared = with_diff_mask_rules(shared, rules);
    require(parse_diff_configuration(shared.files(), policy.local_text()).mask_policy().confirmation_bytes == 4096,
        "Local edit shadowed later Shared confirmation size");
    require(!parse_diff_configuration(shared.files(), result.local_text()).mask_rules().enabled[0], "Local edit shadowed later Shared rule");
}
void tests()
{
    const auto typed = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\n[units.unit]\ntype_pdb_path='../types/program.pdb'\n"}});
    require(typed.units().at("unit").type_pdb_path == "../types/program.pdb", "PDB default was not retained");
    const auto repathed = with_diff_build_paths(typed, {"../source", "../build", "unit", "unit.obj", "unit.cpp"});
    require(repathed.units().at("unit").type_pdb_path == typed.units().at("unit").type_pdb_path,
            "Build-path edits dropped independent type evidence settings");
    require(parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit]\ntype_pdb_path='/absolute.pdb'\n"}}).units().at("unit").type_pdb_path == "/absolute.pdb", "Absolute PDB refused");
    loads_problem({{"diff.toml", "schema_version=1\n[units.unit]\ntype_pdb_path=3\n"}});
    DiffConfiguration empty;
    require(empty.empty() && empty.files().empty() && empty.preferences().name, "Default configuration changed");
    DiffConfiguration::Files files{{"diff.toml", "schema_version=1\nsource_root='../src'\nrebuilt_root='../build'\n"
        "[units.unit]\nobject_path='unit.obj'\nsource_path='unit.cpp'\ncomplete=true\n"
        "[criteria]\nname=true\nstorage=false\nrelax_externals=false\n"},
        {"diff/pairs.csv", "id,unit,target,base_symbol\npair-1,unit,missing-target,OriginalName\n"},
        {"diff/ignored.csv", "id,unit,target,note\nignore-1,unit,another-missing-target,Reviewed library copy\n"}};
    auto configuration = parse_diff_configuration(files);
    require(configuration.source_root() == "../src" && configuration.rebuilt_root() == "../build", "External relative roots rejected");
    require(configuration.units().at("unit").complete && configuration.units().at("unit").object_path == "unit.obj", "Unit fields lost");
    require(!configuration.preferences().storage && !configuration.preferences().relax_externals, "Independent criteria collapsed");
    require(configuration.pairs().size() == 1 && configuration.ignored().size() == 1, "Dangling optional decisions not retained");
    const auto paired = with_diff_pair(configuration, "unit", "new-target", "Name,\"quoted\"");
    require(paired.pairs().size() == 2 && paired.pairs().back().base_symbol == "Name,\"quoted\""
        && paired.ignored().size() == 1, "Pair writer lost CSV escaping or unrelated decisions");
    require(with_diff_pair(paired, "unit", "new-target", "Name,\"quoted\"") == paired, "Unchanged pair was rewritten");
    const auto rebound = with_diff_pair(paired, "unit", "new-target", "Other");
    require(rebound.pairs().back().id == paired.pairs().back().id, "Pair edit changed stable decision identity");
    bool conflict = false;
    try { (void)with_diff_pair(configuration, "unit", "new-target", "OriginalName"); }
    catch (const ValidationError&) { conflict = true; }
    require(conflict, "Pair edit silently stole another target's base");
    auto preferences = configuration.preferences(); preferences.mapped_address = true;
    const auto defaults = with_diff_preferences(configuration, preferences);
    require(defaults.preferences().mapped_address && defaults.units().at("unit").complete
        && defaults.source_root() == configuration.source_root() && defaults.pairs().size() == 1,
        "Preferences writer dropped unit paths or manual decisions");
    const DiffBuildCommand all{"tools/build", {"", "--config", "Release build", "literal={{unit}}"}, "."};
    const DiffBuildCommand unit{"compiler", {"/c", "{source}", "/Fo{object}", "{unit}"}, "../work"};
    const auto commands = with_diff_build_command(with_diff_build_command(configuration, "all", all), "unit", unit);
    require(commands.build_commands().at("all") == all && commands.build_commands().at("unit") == unit,
        "Build proposals lost ordered/empty arguments");
    require(commands.source_root() == configuration.source_root() && commands.pairs().size() == 1,
        "Build proposal writer lost unrelated settings");
    require(with_diff_build_command(commands, "all", all) == commands, "Unchanged proposal rewritten");
    require(same_diff_build_settings(commands, with_diff_preferences(commands, preferences)), "Preferences changed build semantics");
    require(!same_diff_build_settings(commands, configuration), "Command changes passed service guard");
    auto rooted_files = commands.files();
    auto& rooted = rooted_files.at("diff.toml");
    const auto root_at = rooted.find("../src"); require(root_at != rooted.npos, "Missing source root");
    rooted.replace(root_at, 6, "../other");
    require(!same_diff_build_settings(commands, parse_diff_configuration(rooted_files)), "Build source root change passed service guard");
    const auto removed = without_diff_build_command(without_diff_build_command(commands, "all"), "unit");
    require(removed.build_commands().empty() && removed.pairs().size() == 1, "Command removal lost decisions");
    require(without_diff_build_command(removed, "all") == removed, "Missing command removal rewritten");
    for (const auto* body : {"[build]\nrun={}\n", "[build.all]\nprogram='compiler'\n",
        "[build.all]\nprogram='compiler'\narguments='args'\n",
        "[build.all]\nprogram='compiler'\narguments=[1]\n",
        "[build.all]\nprogram='compiler'\narguments=[]\nenvironment={}\n",
        "[build.all]\nprogram='compiler'\narguments=['{typo}']\n",
        "[build.all]\nprogram='compiler'\narguments=['{unit']\n",
        "[build.all]\nprogram='compiler'\narguments=['unit}']\n",
        "[build.all]\nprogram='compiler'\narguments=[]\napproved=true\n"})
    {
        require(parse_diff_configuration({{"diff.toml", std::string("schema_version=1\n") + body}}).build_commands().empty()
            && !parse_diff_configuration({{"diff.toml", std::string("schema_version=1\n") + body}}).problem().empty(),
            "Invalid build did not fail closed with a problem");
        loads_problem({{"diff.toml",std::string("schema_version=1\n")+body}});
    }
    bool oversized = false;
    try { auto huge = all; huge.arguments.assign(5, std::string(4096, 'x')); (void)with_diff_build_command(commands, "all", huge); }
    catch (const ValidationError&) { oversized = true; }
    require(oversized, "Aggregate command budget ignored");
    const auto paths = with_diff_build_paths(commands, {"../source2", "../out", "unit", "real/unit.obj", "src/unit.cpp"});
    require(paths.source_root() == "../source2" && paths.units().at("unit").object_path == "real/unit.obj"
        && paths.units().at("unit").complete && paths.build_commands() == commands.build_commands(), "Path editor lost commands or completion metadata");
    require(with_diff_build_paths(paths, {"../source2", "../out", "unit", "real/unit.obj", "src/unit.cpp"}) == paths, "Unchanged paths rewritten");
    bool absolute_path = false;
    try { (void)with_diff_build_paths(paths, {"C:/absolute", "../out", {}, {}, {}}); }
    catch (const ValidationError&) { absolute_path = true; }
    require(absolute_path, "Shared path editor accepted an absolute root");
    DiffMaskRules rules;
    rules.enabled[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    rules.confirmed_large[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    const auto ruled = with_diff_mask_rules(commands, rules);
    require(ruled.mask_rules() == rules && same_diff_build_settings(ruled, commands),
            "Rule edit altered build semantics");
    const DiffMaskPolicy policy{false, 5000};
    const auto repolicy = with_diff_mask_policy(ruled, policy);
    require(repolicy.mask_rules() == rules && repolicy.mask_policy() == policy,
            "Mask policy edit dropped independent rules");
    require(with_diff_mask_rules(repolicy, {}).mask_policy() == policy, "Rule removal reset listed-mask policy");
    require(with_diff_mask_rules(ruled, rules) == ruled, "Unchanged rules rewritten");
    require(parse_diff_configuration(ruled.files()).mask_rules() == rules, "Rules did not round trip");
    DiffMaskRules enabled_rule;
    enabled_rule.enabled[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    auto acknowledged_rule = enabled_rule;
    acknowledged_rule.confirmed_large[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    const std::pair<const char *, DiffMaskRules> invalid_rule_cases[] = {
        {"debug_data=1\n", {}}, {"unknown=true\n", {}}, {"confirmed_large=['debug_data']\n", {}},
        {"debug_data=true\nconfirmed_large=['debug_data','debug_data']\n", acknowledged_rule},
        {"confirmed_large=1\n", {}},
        {"debug_data=true\nconfirmed_large=['unknown']\n", enabled_rule}};
    for (const auto &[body, expected_rules] : invalid_rule_cases)
        loads_problem({{"diff.toml", std::string("schema_version=1\n[masks.rules]\n") + body}}, expected_rules);
    const DiffLinkedSettings linked{"bin/game.exe", "bin/game.map", "link/inputs.json", "link/resources.json"};
    const auto linked_config = with_diff_linked_paths(ruled, linked);
    require(linked_config.linked() == linked && linked_config.mask_rules() == rules &&
                same_diff_build_settings(linked_config, ruled),
            "Linked paths altered unrelated settings or build approval semantics");
    require(with_diff_linked_paths(linked_config, linked) == linked_config, "Unchanged linked paths rewritten");
    require(parse_diff_configuration(linked_config.files()).linked() == linked, "Linked paths did not round trip");
    require(with_diff_linked_paths(linked_config, {}).linked() == DiffLinkedSettings{}, "Linked paths did not clear");
    for (const auto* body :
         {"image_path=1\n", "resource_inputs_path=1\n", "program='link.exe'\n"})
        loads_problem({{"diff.toml", std::string("schema_version=1\n[linked]\n") + body}});
    const auto original = files;
    NativeTaskControl callback;
    callback.progress = [&](const NativeTaskProgress&) { files.clear(); };
    auto sealed = parse_diff_configuration(files, &callback);
    require(sealed == configuration && sealed.files() == original, "Progress callback mutated immutable settings");
    auto copy = configuration;
    files = original; files["diff.toml"] = "schema_version=1\n";
    require(copy == configuration && !(parse_diff_configuration(files) == copy), "Settings copy did not retain its state");
    for (const auto* root : {"\\\\server\\source", "some//path", "../NUL/file"})
        loads_problem({{"diff.toml", std::string("schema_version=1\nsource_root='") + root + "'\n"}});
    require(!parse_diff_configuration({{"diff.toml", "schema_version=1\r\n"}}).empty(), "CRLF settings did not load");
    require(!parse_diff_configuration({{"diff.toml", std::string("\xef\xbb\xbf") + "schema_version=1\n"}}).empty(), "BOM settings did not load");
    refuses({{"diff.toml", std::string("schema_version=1\n#\xff\n")}});
    refuses({{"diff.toml", "schema_version=1.0\n"}});
    require(parse_diff_configuration({{"diff.toml", "schema_version=2\n"}}).problem().empty(), "Schema 2 refused");
    require(!parse_diff_configuration({{"diff.toml", "schema_version=1\nbuild='untrusted.exe'\n"}}).problem().empty(), "Bad build lacked a problem");
    loads_problem({{"diff.toml", "schema_version=1\n[criteria]\nname=1\n"}});
    require(parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.unit]\nobject_path='/absolute.obj'\n"}}).units().at("unit").object_path == "/absolute.obj", "Absolute object refused");
    const auto full = parse_diff_configuration({{"diff.toml", "schema_version=1\n[build.all]\nprogram='C:/compiler.exe'\narguments=[]\ndirectory='C:\\work'\n[linked]\nimage_path='/absolute.exe'\nmap_path='C:/build.map'\nresource_inputs_path='/absolute.json'\n"}});
    require(full.build_commands().at("all").program == "C:/compiler.exe" && full.build_commands().at("all").directory == "C:/work" && full.linked().resource_inputs_path == "/absolute.json", "Absolute command or linked path refused");
    refuses({{"diff/not-an-extension.csv", "arbitrary"}});
    refuses({{"diff/pairs-0.csv", "id,unit,target,base_symbol\n"}});
    refuses({{"diff/pairs.csv", "wrong,header\n"}});
    refuses({{"diff/pairs.csv", "id,unit,target,base_symbol\na,u,x,name\nb,u,y,name\n"}});
    refuses({{"diff/pairs.csv", "id,unit,target,base_symbol\na,u,x,name\nb,u,x,other\n"}});
    refuses({{"diff.toml", "schema_version=1\n#" + std::string(4096, 'x')}});
    require(is_diff_configuration_path("diff/pairs-1.csv") && !is_diff_configuration_path("diff/pairs-01.csv"), "Partition-name admission differs");
    // diff.toml holds a row per unit and can't be split, so a project with many units still loads.
    std::string many = "schema_version=1\n";
    for (unsigned n = 0; n < 12000; ++n)
        many += "[units.unit" + std::to_string(n) + "]\nobject_path='objects/module" + std::to_string(n) + ".obj'\n";
    require(many.size() > 512 * 1024 && parse_diff_configuration({{"diff.toml", many}}).units().size() == 12000,
            "A diff.toml with a row per unit was refused for its size");
    std::stop_source stopped; stopped.request_stop(); NativeTaskControl control{stopped.get_token()};
    bool cancelled = false;
    try { (void)parse_diff_configuration(original, &control); } catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled, "Pre-cancellation ignored");
}
void layers()
{
    const DiffConfiguration::Files shared{{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../shared'\n[criteria]\nname=false\nstorage=false\n[units.unit]\nobject_path='shared.obj'\nsource_path='source.cpp'\ncomplete=true\n[build]\ncommand='shared build'\nrun_in='shared'\n[build.all]\nprogram='shared-tool'\narguments=['--shared']\ndirectory='work'\n"}};
    const std::string local = "\xef\xbb\xbfschema_version=1\r\nrebuilt_root='../local'\r\n[criteria]\r\nname=true\r\n[units.unit]\r\nobject_path='local.obj'\r\n[build]\r\ncommand='local build'\r\n[build.all]\r\nprogram='local-tool'\r\narguments=[]\r\n";
    const auto config = parse_diff_configuration(shared, local);
    require(config.source_root() == "../source" && config.rebuilt_root() == "../local", "Scalar precedence failed");
    require(config.preferences().name && !config.preferences().storage, "Criteria were replaced whole");
    require(config.units().at("unit").object_path == "local.obj" && config.units().at("unit").source_path == "source.cpp"
        && config.units().at("unit").complete, "Unit fields were replaced whole");
    require(config.command() == "local build" && config.run_in().empty(), "Command inherited Shared Run in");
    require(config.build_commands().at("all").program == "local-tool" && config.build_commands().at("all").directory == ".",
        "Command table inherited Shared fields");
    const auto run_only = parse_diff_configuration(shared, "schema_version=1\n[build]\nrun_in='local'\n");
    require(run_only.command() == "shared build" && run_only.run_in() == "shared", "Run in crossed layers");
    require(config.origin("source_root") == DiffSettingsFile::Shared && config.origin("rebuilt_root") == DiffSettingsFile::ThisMachine
        && config.origin("units.unit.source_path") == DiffSettingsFile::Shared, "Setting origin was lost");
    require(config.local_text() == local && config.files() == shared && config.has_shared_files(), "Raw layer bytes changed");
    require(config.digest() != parse_diff_configuration(shared).digest() && !(config == parse_diff_configuration(shared)), "Local identity was ignored");
    require(config == parse_diff_configuration(shared, local) && config.digest() == parse_diff_configuration(shared, local).digest(), "Layer identity is unstable");
    for (bool bad_shared : {false, true}) {
        const DiffConfiguration::Files bad{{"diff.toml", "schema_version=1\n[build.all]\nprogram='broken'\n"}};
        const auto closed = bad_shared ? parse_diff_configuration(bad, local) : parse_diff_configuration(shared, bad.at("diff.toml"));
        require(closed.command().empty() && closed.build_commands().empty() && (!closed.problem().empty() || !closed.local_problem().empty()),
            "A build problem in one layer exposed the other command");
    }
    for (const auto* broken : {"not TOML [", "schema_version=99\n"}) {
        const auto bad = parse_diff_configuration(shared, broken);
        require(bad.rebuilt_root() == "../shared" && bad.local_text() == broken && !bad.local_problem().empty(), "Bad local layer stopped Shared settings");
        require(bad.build_commands().empty() && bad.command().empty(), "Bad local layer exposed Shared build");
    }
    const auto bad_value = parse_diff_configuration(shared,"schema_version=1\nsource_root=7\n");
    require(!bad_value.local_problem().empty() && bad_value.source_root()=="../source"
        && bad_value.command()=="shared build" && bad_value.build_commands()==parse_diff_configuration(shared).build_commands(),
        "A problem outside build disabled valid build settings");
    const auto local_only = parse_diff_configuration({}, local);
    require(!local_only.has_shared_files() && !local_only.empty(), "Local-only layer counted as Shared");
    auto prefs = config.preferences(); prefs.type = false;
    const auto shared_write = with_diff_preferences(config, prefs, DiffSettingsFile::Shared);
    require(shared_write.local_text() == local, "Shared writer changed local bytes");
    const auto local_write = with_diff_preferences(config, prefs, DiffSettingsFile::ThisMachine);
    require(local_write.files() == shared && local_write.local_text().starts_with("\xef\xbb\xbf")
        && local_write.local_text().find("\r\n") != std::string::npos && !local_write.preferences().type, "Local writer lost Shared bytes or text style");
    require(without_local_setting(config, "rebuilt_root").rebuilt_root() == "../shared", "Removing local key did not restore Shared value");
    const auto crlf = parse_diff_configuration({{"diff.toml", "\xef\xbb\xbfschema_version=1\r\n"}});
    require(with_diff_preferences(crlf, prefs).files().at("diff.toml").starts_with("\xef\xbb\xbf")
        && with_diff_preferences(crlf, prefs).files().at("diff.toml").find("\r\n") != std::string::npos, "Shared writer lost BOM or CRLF");
    require(with_diff_pair(config, "unit", "symbol", "name").local_text() == local, "Decision writer lost local bytes");
    const auto decisions = with_diff_pair(config, "unit", "symbol", "name");
    require(with_diff_preferences(decisions, prefs).files().at("diff/pairs.csv") == decisions.files().at("diff/pairs.csv")
        && with_diff_preferences(decisions, prefs, DiffSettingsFile::ThisMachine).files() == decisions.files(),
        "A table writer lost Shared decisions while selecting its layer");
    require(!with_diff_unit_complete(config, "unit", false, DiffSettingsFile::ThisMachine).units().at("unit").complete,
        "Local false did not override Shared true");
    require(config.origin("build.run_in") == DiffSettingsFile::ThisMachine
        && config.origin("build.all.directory") == DiffSettingsFile::ThisMachine, "Whole command origins inherited Shared defaults");
    const auto one = parse_diff_configuration({}, "schema_version=1\n[criteria]\nname=false\n");
    require(without_local_setting(one, "criteria.name").local_text().empty(), "Removing the last nested setting kept an empty local file");
    const auto one_command = with_diff_build_command({}, "all", {"tool", {}, "."}, DiffSettingsFile::ThisMachine);
    require(without_diff_build_command(one_command, "all", DiffSettingsFile::ThisMachine).local_text().empty(), "Removing the last command kept an empty local file");
    const DiffLinkedSettings linked{"bin/original.exe", "bin/link.map", "bin/inputs.json", "bin/resources.json"};
    DiffMaskRules mask_rules; mask_rules.enabled[0] = true;
    const auto shared_masks = with_diff_mask_policy(with_diff_mask_rules({}, mask_rules), {false, 8192});
    require(with_diff_mask_policy(shared_masks, {}, DiffSettingsFile::ThisMachine).mask_policy() == DiffMaskPolicy{},
        "Local default mask policy did not override Shared values");
    require(with_diff_mask_rules(shared_masks, {}, DiffSettingsFile::ThisMachine).mask_rules() == DiffMaskRules{},
        "Local false mask rules did not override Shared true");
    for (auto file : {DiffSettingsFile::Shared, DiffSettingsFile::ThisMachine}) {
        const std::vector<DiffConfiguration> replacements{
            with_diff_linked_paths(config, linked, file), with_diff_unit_complete(config, "unit", false, file),
            with_diff_build_command(config, "unit", {"compiler", {}, "."}, file), without_diff_build_command(config, "unit", file),
            with_diff_mask_policy(config, {false, 8192}, file), with_diff_mask_rules(config, mask_rules, file)};
        for (const auto& changed : replacements)
            require(file == DiffSettingsFile::Shared ? changed.local_text() == local : changed.files() == shared,
                "A settings writer changed the other layer");
    }
    std::size_t parses = 0; NativeTaskControl reuse_control;
    reuse_control.progress = [&](const NativeTaskProgress& p) { if (p.phase == "diff-settings") ++parses; };
    require(parse_diff_configuration(shared, local, &reuse_control, &config) == config && parses == 0, "Unchanged local text was parsed again");

    const auto changed_paths = with_diff_build_paths(config, {"../source", "../different", {}, {}, {}}, DiffSettingsFile::ThisMachine);
    require(changed_paths.files() == shared && changed_paths.rebuilt_root() == "../different", "Path writer crossed layers");
}

void shared_writers_do_not_copy_effective_values()
{
    const auto c = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../shared'\n"}},
        "schema_version=1\nrebuilt_root='../mine'\npadding='report'\n[criteria]\nname=false\n"
        "[linked]\nimage_path='mine.exe'\n[build.all]\nprogram='mine-tool'\narguments=[]\n");
    auto p = c.preferences(); p.type = false;
    const auto preferences = with_diff_preferences(c, p);
    const auto shared = parse_diff_configuration(preferences.files());
    require(shared.preferences().name && shared.preferences().padding == "ignore" && !shared.preferences().type,
        "Shared preferences copied This machine values");
    require(preferences.local_text() == c.local_text(), "Shared edit changed This machine");
    const auto paths = with_diff_build_paths(c, {"../src", c.rebuilt_root(), {}, {}, {}});
    require(parse_diff_configuration(paths.files()).rebuilt_root() == "../shared" && paths.source_root() == "../src",
        "Shared paths copied This machine's objects folder");
    require(with_diff_build_command(c, "all", c.build_commands().at("all")).files() == c.files(),
        "Unchanged command copied This machine into Shared");
    auto linked = c.linked(); linked.map_path = "shared.map";
    require(parse_diff_configuration(with_diff_linked_paths(c, linked).files()).linked().image_path.empty(),
        "Shared linked paths copied This machine's image");
    const auto shadowed = [&](auto edit) {
        try { edit(); } catch (const ValidationError& error) {
            require(std::string_view(error.what()).find("This machine") != std::string_view::npos,
                "Shadowed Shared edit did not explain its target");
            return;
        }
        throw std::runtime_error("Shared edit of This machine key silently had no effect");
    };
    p.name = true; shadowed([&] { with_diff_preferences(c, p); });
    shadowed([&] { without_diff_build_command(c, "all"); });
    const auto done = parse_diff_configuration({}, "schema_version=1\n[units.unit]\ncomplete=true\n");
    shadowed([&] { with_diff_unit_complete(done, "unit", false); });
    const auto masks = parse_diff_configuration({}, "schema_version=1\n[masks]\nenabled=false\n");
    auto policy = masks.mask_policy(); policy.confirmation_bytes = 8192;
    require(parse_diff_configuration(with_diff_mask_policy(masks, policy).files()).mask_policy().enabled,
        "Shared mask policy copied This machine enabled flag");
    const auto bad_shared = parse_diff_configuration({{"diff.toml", "schema_version=1\nbuild='bad'\n"}},
        "schema_version=1\n[build.all]\nprogram='mine-tool'\narguments=[]\n");
    require(bad_shared.build_commands().empty() && bad_shared.origin("build.all") == DiffSettingsFile::ThisMachine,
        "A build problem hid the file that owns a command");
    shadowed([&] { with_diff_build_command(bad_shared, "all", {"different-tool", {}, "."}); });
}

void build_writer_repairs_a_bad_table()
{
    const auto bad = parse_diff_configuration({{"diff.toml", "schema_version=1\nbuild='bad'\n"}});
    require(!bad.problem().empty() && bad.build_commands().empty(), "Bad build was not disabled");
    const auto repaired = with_diff_build_command(bad,"all",{"shared-tool",{},"."});
    require(repaired.problem().empty() && repaired.build_commands().at("all").program=="shared-tool",
        "An explicit command edit did not replace the invalid build table");
}

void local_read_problem_survives_shared_writer()
{
    auto c = with_diff_build_command({}, "all", {"tool", {}, "."});
    c = with_local_text(c, "", ".local/diff.toml line 1: Cannot read This machine's settings.");
    auto p = c.preferences(); p.type = false;
    const auto edited = with_diff_preferences(c, p);
    require(!edited.local_problem().empty() && edited.build_commands().empty(),
        "A Shared writer dropped the local read problem and restored build commands");
    require(with_local_text(c, "").local_problem() == c.local_problem(), "Unchanged local reattachment lost its problem");
    const auto removed=without_diff_build_command(c,"all");
    require(parse_diff_configuration(removed.files()).build_commands().empty() && !removed.local_problem().empty(),
        "A Shared command removal used the disabled effective command map instead of its target file");
}
void malformed_local_edits_report_validation_errors()
{
    const auto c = parse_diff_configuration({}, "[broken");
    const auto check = [&](auto edit) {
        try { edit(); } catch (const ValidationError& error) {
            require(std::string_view(error.what()).find(".local/diff.toml") != std::string_view::npos, "Malformed edit did not name This machine file"); return;
        }
        throw std::runtime_error("Malformed local edit did not produce ValidationError");
    };
    check([&] { with_diff_mask_policy(c, {}, DiffSettingsFile::ThisMachine); });
    check([&] { with_diff_unit_complete(c, "unit", true, DiffSettingsFile::ThisMachine); });
    check([&] { without_local_setting(c, "criteria.name"); });
}

void raw_limits_apply_to_written_text()
{
    const auto command = std::string(3000, '\\') + "'x";
    const auto c = parse_diff_configuration({{"diff.toml", "schema_version=1\n[build]\ncommand='''" + command + "'''\n"}});
    require(c.command() == command && c.problem().empty(), "TOML formatting invented an overlong input line");
}

void local_problems_never_refuse_shared_decisions()
{
    auto shared = with_diff_build_command(with_diff_mask_policy({}, {true, 8192}), "all", {"tool", {}, "."});
    DiffMask mask;
    mask.id = "large-mask"; mask.image_sha256 = std::string(64, 'a');
    mask.location = DiffMaskLocation::Rva; mask.offset = 0x1000; mask.size = 6000;
    mask.note = "Synthetic large mask";
    shared = with_diff_mask(shared, mask);
    const std::string local = "schema_version=1\n[masks]\nconfirmation_bytes=4096\n";
    const auto configuration = parse_diff_configuration(shared.files(), local);
    require(configuration.mask_policy().confirmation_bytes == 8192 && configuration.masks().size() == 1
        && configuration.local_text() == local && !configuration.local_problem().empty(),
        "A local setting that conflicts with Shared decisions refused the project");
    require(configuration.build_commands().empty(), "A bad local layer left Shared build commands enabled");
    auto smaller = mask; smaller.size = 1000;
    const auto repaired_shared = with_diff_mask(shared, smaller);
    const auto repaired = parse_diff_configuration(repaired_shared.files(), local, nullptr, &configuration);
    require(repaired.local_problem().empty() && repaired.mask_policy().confirmation_bytes == 4096,
        "A corrected Shared decision did not restore the unchanged local layer");
}

}
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(
        argc, argv,
        {
            {"unrelated_local_problem_does_not_refuse_a_safe_write",
             unrelated_local_problem_does_not_refuse_a_safe_write},
            {"invalid_shared_mask_scalars_load_as_problems", invalid_shared_mask_scalars_load_as_problems},
            {"nearest_path_ranks_more_than_eight_equal_basenames",
             nearest_path_ranks_more_than_eight_equal_basenames},
            {"rename_keeps_malformed_local_text", rename_keeps_malformed_local_text},
            {"renamed_key_typo_and_legacy_name", renamed_key_typo_and_legacy_name},
            {"rename_does_not_move_other_files_libraries", rename_does_not_move_other_files_libraries},
            {"build_prefix_typos_load_without_dropping_valid_settings",
             build_prefix_typos_load_without_dropping_valid_settings},
            {"conflicting_object_problems_name_each_written_key",
             conflicting_object_problems_name_each_written_key},
            {"setting_problems_use_the_written_key", setting_problems_use_the_written_key},
            {"stale_object_suggestions_use_a_bounded_index", stale_object_suggestions_use_a_bounded_index},
            {"nonempty_object_settings_keep_no_project_snapshot",
             nonempty_object_settings_keep_no_project_snapshot},
            {"outside_comment_edits_have_no_writer_notice", outside_comment_edits_have_no_writer_notice},
            {"library_paths_load_without_probes", library_paths_load_without_probes},
            {"object_setting_rekey_keeps_ids_and_moves_bare_path_keys",
             object_setting_rekey_keeps_ids_and_moves_bare_path_keys},
            {"object_setting_writers_keep_keys", object_setting_writers_keep_keys},
            {"object_path_keys_and_id_precedence", object_path_keys_and_id_precedence},
            {"ambiguous_object_names_apply_to_neither_file", ambiguous_object_names_apply_to_neither_file},
            {"moved_object_key_is_reported_with_nearest_path",
             moved_object_key_is_reported_with_nearest_path},
            {"object_settings_index_work_at_two_sizes", object_settings_index_work_at_two_sizes},
            {"scalar_insert_remove_and_version", scalar_insert_remove_and_version},
            {"structural_rewrite_is_reported", structural_rewrite_is_reported},
            {"standalone_object_lookup_keeps_key_namespaces", standalone_object_lookup_keeps_key_namespaces},
            {"object_key_namespaces_keep_layers_separate", object_key_namespaces_keep_layers_separate},
            {"root_object_rekey_keeps_qualified_path", root_object_rekey_keeps_qualified_path},
            {"empty_object_settings_keep_no_project_snapshot",
             empty_object_settings_keep_no_project_snapshot},
            {"library_rekey_keeps_parent_components", library_rekey_keeps_parent_components},
            {"mixed_line_endings_survive_scalar_edits", mixed_line_endings_survive_scalar_edits},
            {"scalar_text_survives", scalar_text_survives},
            {"hand_settings", hand_settings},
            {"settings_paths", settings_paths},
            {"local_mask_edits_keep_untouched_keys_shared", local_mask_edits_keep_untouched_keys_shared},
            {"shared_path_edits_keep_unchanged_absolute_values",
             shared_path_edits_keep_unchanged_absolute_values},
            {"local_writers_keep_untouched_keys_shared", local_writers_keep_untouched_keys_shared},
            {"shared_command_writer_refuses_network_paths", shared_command_writer_refuses_network_paths},
            {"resolve_paths", resolve_paths},
            {"local_network_paths_survive_other_writers", local_network_paths_survive_other_writers},
            {"problem_oracle_rejects_retained_values_and_probes",
             problem_oracle_rejects_retained_values_and_probes},
            {"tests", tests},
            {"layers", layers},
            {"build_writer_repairs_a_bad_table", build_writer_repairs_a_bad_table},
            {"raw_limits_apply_to_written_text", raw_limits_apply_to_written_text},
            {"local_read_problem_survives_shared_writer", local_read_problem_survives_shared_writer},
            {"malformed_local_edits_report_validation_errors",
             malformed_local_edits_report_validation_errors},
            {"shared_writers_do_not_copy_effective_values", shared_writers_do_not_copy_effective_values},
            {"local_problems_never_refuse_shared_decisions", local_problems_never_refuse_shared_decisions},
        });
}

TEST_CASE(invalid_mask_threshold_loads_with_a_keyed_problem)
{
    for (const auto local : {false, true}) {
        const std::string valid = "source_root='source'\n[build]\ncommand='echo harmless'\n";
        const std::string bad = "[masks]\nenabled=false\nconfirmation_bytes=67108865\n";
        const auto c = local ? parse_diff_configuration({{"diff.toml", valid}}, bad)
                             : parse_diff_configuration({{"diff.toml", valid + bad}});
        require(c.source_root() == "source" && c.command() == "echo harmless", "Bad mask value refused other settings");
        require(!c.mask_policy().enabled && c.mask_policy().confirmation_bytes == DiffMaskPolicy{}.confirmation_bytes,
                "Invalid threshold was applied or a valid mask setting was lost");
        require(std::ranges::any_of(c.problems(), [&](const auto &problem) {
            return problem.file == (local ? ".local/diff.toml" : "diff.toml") &&
                   problem.message.starts_with("masks.confirmation_bytes:") &&
                   problem.message.find("64 MiB") != std::string::npos;
        }), "Invalid threshold lost its key or reason");
    }
}
TEST_CASE(invalid_mask_acknowledgments_drop_only_invalid_entries)
{
    for (const auto local : {false, true}) {
        const std::string shared = "source_root='source'\n[build]\ncommand='echo harmless'\n"
            "[masks.rules]\nchecksum=true\ncoff_timestamp=false\n";
        const std::string acknowledgments =
            "confirmed_large=['checksum','unknown',7,'checksum','coff_timestamp']\n";
        const auto c = local ? parse_diff_configuration({{"diff.toml", shared}}, "[masks.rules]\n" + acknowledgments)
                             : parse_diff_configuration({{"diff.toml", shared + acknowledgments}});
        require(c.source_root() == "source" && c.command() == "echo harmless", "Bad mask entry refused other settings");
        const auto checksum = static_cast<std::size_t>(DiffMaskRule::Checksum);
        require(c.mask_rules().enabled[checksum] && c.mask_rules().confirmed_large[checksum], "Valid acknowledgment was dropped");
        require(std::ranges::count(c.mask_rules().confirmed_large, true) == 1, "An invalid acknowledgment was applied");
        require(std::ranges::count_if(c.problems(), [&](const auto &problem) {
            return problem.file == (local ? ".local/diff.toml" : "diff.toml") &&
                   problem.message.starts_with("masks.rules.confirmed_large:");
        }) == 4, "Bad acknowledgment entries did not each get a keyed reason");
    }
    std::string oversized = "[masks.rules]\nchecksum=true\nconfirmed_large=[";
    for (std::size_t n = 0; n <= diff_mask_rule_count; ++n)
        oversized += (n ? "," : "") + std::string("'checksum'");
    oversized += "]\n";
    const auto bounded = parse_diff_configuration({{"diff.toml", oversized}});
    require(bounded.mask_rules().enabled[static_cast<std::size_t>(DiffMaskRule::Checksum)] &&
                !bounded.mask_rules().confirmed_large[static_cast<std::size_t>(DiffMaskRule::Checksum)],
            "Oversized acknowledgment value was applied or a valid sibling was dropped");
    require(bounded.problems().size() == 1 &&
                bounded.problems()[0].message == "masks.rules.confirmed_large: invalid rule acknowledgments",
            "Acknowledgment budget refusal lost its key or reason");
    DiffMaskRules invalid;
    invalid.confirmed_large[0] = true;
    bool refused = false;
    try { (void)with_diff_mask_rules({}, invalid); }
    catch (const ValidationError &) { refused = true; }
    require(refused, "Direct mask rule edit accepted an invalid acknowledgment");
}
