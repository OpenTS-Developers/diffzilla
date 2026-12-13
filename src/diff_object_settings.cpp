#include "diffzilla/diff_object_settings.hpp"
#include "project_read_access.hpp"
#include "portable_path.hpp"
#include "diff_settings_text.hpp"
#include "diff_settings_hand.hpp"
#include <algorithm>
#include <set>
#include <limits>
#include <unordered_set>
namespace diffzilla {
namespace {
using Less=detail::PortablePathLess;
bool same_path(std::string_view a,std::string_view b){return !Less{}(a,b)&&!Less{}(b,a);}
std::string object_key(std::string value){std::replace(value.begin(),value.end(),'\\','/');const auto normalized=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()),value.size())).lexically_normal().generic_u8string();value.assign(reinterpret_cast<const char*>(normalized.data()),normalized.size());if(value.size()>=4 && same_path(std::string_view(value).substr(value.size()-4),".obj"))value.resize(value.size()-4);return value;}
std::size_t path_edit_distance(std::string_view a,std::string_view b){std::vector<std::size_t> row(b.size()+1);for(std::size_t i=0;i<row.size();++i)row[i]=i;for(std::size_t i=0;i<a.size();++i){auto prev=row[0];row[0]=i+1;for(std::size_t j=0;j<b.size();++j){auto old=row[j+1];row[j+1]=std::min({row[j+1]+1,row[j]+1,prev+(a[i]!=b[j])});prev=old;}}return row.back();}
class PathSuggestions {
    std::map<std::string, std::map<std::string, std::pair<std::string, std::string>>, Less> names_;
    static std::string basename(std::string_view path){const auto slash=path.find_last_of('/');return std::string(path.substr(slash==path.npos?0:slash+1));}
public:
  void add(std::string_view path)
  {
      const auto key = object_key(std::string(path));
      names_[basename(key)].emplace(std::string(key.rbegin(), key.rend()), std::pair{key, std::string(path)});
  }
    std::string nearest(std::string_view key,std::size_t& examined) const {
        if(names_.empty())return {};
        const auto name=basename(key);std::vector<const std::pair<std::string,std::string>*> candidates;
        const auto take = [&](const auto &bucket) {
            for (const auto &[rank, path] : bucket)
            {
                (void)rank;
                if (candidates.size() == 8)
                    break;
                candidates.push_back(&path);
            }
        };
        if (const auto same = names_.find(name); same != names_.end())
        {
            // Reverse-path order indexes common parent suffixes. Only the eight neighbours
            // need the more expensive distance calculation, even with thousands of util.obj files.
            const auto &bucket = same->second;
            auto next = bucket.lower_bound(std::string(key.rbegin(), key.rend())), previous = next;
            while (candidates.size() < 8 && (next != bucket.end() || previous != bucket.begin()))
            {
                if (next != bucket.end())
                {
                    candidates.push_back(&next->second);
                    ++next;
                }
                if (candidates.size() < 8 && previous != bucket.begin())
                {
                    --previous;
                    candidates.push_back(&previous->second);
                }
            }
        }
        else {
            auto next=names_.lower_bound(name),previous=next;
            for(unsigned n=0;n<4 && candidates.size()<8;++n){if(next!=names_.end()){take(next->second);++next;}if(previous!=names_.begin()){--previous;take(previous->second);}}
        }
        std::string result;std::size_t best=std::numeric_limits<std::size_t>::max();
        for(const auto* candidate:candidates) {
            ++examined;
            auto a=key,b=std::string_view(candidate->first);
            while(!a.empty()&&!b.empty()&&a.front()==b.front()){a.remove_prefix(1);b.remove_prefix(1);}
            while(!a.empty()&&!b.empty()&&a.back()==b.back()){a.remove_suffix(1);b.remove_suffix(1);}
            const auto difference=a.size()>b.size()?a.size()-b.size():b.size()-a.size();
            const auto score=difference+path_edit_distance(a.substr(0,128),b.substr(0,128));
            if(score<best){best=score;result=candidate->second;}
        }
        return result;
    }
};
struct Locations {
    std::map<std::string,DiffSettingsProblem> rows, id_rows, path_rows;
    std::set<std::string> path_keys;
    std::map<std::string,DiffUnitSettings> path_values;
};
Locations locations(const DiffConfiguration& c) {
    Locations result;
    const auto add=[&](std::string_view bytes,const std::string& file) {
        if(bytes.empty())return;
        try {
            const auto layer=file=="diff.toml"?parse_diff_configuration({{"diff.toml",std::string(bytes)}}):parse_diff_configuration({},bytes);
            auto table=detail::settings_source_table(bytes);
            auto clean=detail::settings_source_table(bytes);
            detail::sanitize_hand_settings(clean,file=="diff.toml"?DiffSettingsFile::Shared:DiffSettingsFile::ThisMachine,[](std::size_t,const std::string&,DiffSettingsProblemCode){});
            for(const auto root:{"units","objects"})if(const auto* entries=table[root].as_table())for(const auto& [key,node]:*entries) {
                if(!node.is_table() || !layer.units().contains(std::string(key.str())))continue;
                const std::string name(key.str());result.rows[name]={file,node.source().begin.line,{}};
                if(std::string_view(root)=="objects") {
                    result.path_keys.insert(name);result.path_rows[name]=result.rows[name];
                    auto& value=result.path_values[name];const auto& parsed=layer.units().at(name);
                    const auto* fields=clean["units"][name].as_table();
                    if(fields) {
                        if(fields->contains("object_path"))value.object_path=parsed.object_path;
                        if(fields->contains("source_path"))value.source_path=parsed.source_path;
                        if(fields->contains("type_pdb_path"))value.type_pdb_path=parsed.type_pdb_path;
                        if(fields->contains("complete"))value.complete=parsed.complete;
                        // The merged value, which is empty when the build settings were refused.
                        if(fields->contains("build_command"))if(const auto merged=c.units().find(name);merged!=c.units().end())value.build_command=merged->second.build_command;
                    }
                }else result.id_rows[name]=result.rows[name];
            }
        } catch(const toml::parse_error&) {}
    };
    if(auto at=c.files().find("diff.toml");at!=c.files().end())add(at->second,"diff.toml");
    add(c.local_text(),".local/diff.toml");return result;
}
std::shared_ptr<const ResolvedObjectSettings> resolve(const DiffConfiguration& c,const ProjectReadView& model){
    auto out=std::make_shared<ResolvedObjectSettings>();if(c.units().empty())return out;
    struct Path{std::string spelling;std::vector<std::string> ids;};
    std::map<std::string,Path,Less> paths;std::map<std::string,std::set<std::string,Less>,Less> basenames;std::map<std::string,std::string> ids;
    const auto add=[&](const std::string& id,const std::string& path){++out->objects_indexed;if(path.empty())return;auto key=object_key(path);auto& entry=paths[key];entry.spelling=path;entry.ids.push_back(id);ids[id]=key;const auto slash=key.find_last_of('/');basenames[key.substr(slash==key.npos?0:slash+1)].insert(key);};
    for(const auto& module:model.modules())add(module.id,module.object_path);for(const auto& unit:model.comparison_units())add(unit.id,unit.object_path);
    PathSuggestions suggestions;for(const auto& [path,entry]:paths){(void)path;suggestions.add(entry.spelling);}
    auto provenance=locations(c);
    for(const auto& [key,row]:provenance.path_rows)provenance.rows[key]=row;
    const auto& where=provenance.rows;out->locations=where;
    const auto report=[&](const std::string& key,const std::string& message){auto at=where.find(key);auto problem=at==where.end()?DiffSettingsProblem{"diff.toml",1,{}}:at->second;problem.message=message;problem.object_key=key;out->problems.push_back(std::move(problem));};
    struct Claim{std::string key;const DiffUnitSettings* settings;bool path;};std::map<std::string,std::vector<Claim>> claims;
    for(const auto& [key,setting]:c.units()){
        ++out->keys_looked_up;
        if(ids.contains(key) && !provenance.path_keys.contains(key)){claims[key].push_back({key,&setting,false});continue;}
        const auto* effective=&setting;
        if(ids.contains(key) && provenance.path_keys.contains(key)) {
            effective=&provenance.path_values.at(key);
            if(auto at=provenance.id_rows.find(key);at!=provenance.id_rows.end()) {
                auto problem=at->second;problem.message="Object path settings override the [units] entry "+key+" (ID key). Its other settings are ignored.";problem.object_key=key;out->problems.push_back(std::move(problem));
            }
        }
        const auto normalized=object_key(key);auto found=paths.end();
        if(key.find_first_of("/\\")==key.npos){auto base=basenames.find(normalized);if(base!=basenames.end() && base->second.size()>1){report(key,"Object key "+key+" claims "+std::to_string(base->second.size())+" files. Use a full object path.");continue;}if(base!=basenames.end())found=paths.find(*base->second.begin());}
        else found=paths.find(normalized);
        if(found==paths.end()){
            const auto nearest=suggestions.nearest(normalized,out->nearest_paths_examined);
            out->unmatched_problem_indices.push_back(out->problems.size());
            report(key,"No object matches "+key+"."+(nearest.empty()?"":" Nearest object path: "+nearest+"."));continue;
        }
        for(const auto& id:found->second.ids)claims[id].push_back({key,effective,true});
    }
    for(const auto& [id,entries]:claims){
        const Claim* chosen=nullptr;std::size_t path_claims=0;for(const auto& entry:entries)if(entry.path){chosen=&entry;++path_claims;}
        if(path_claims>1){for(const auto& entry:entries)report(entry.key,"Object key "+entry.key+": Several settings keys claim the same object. Use one object path key.");continue;}
        if(!chosen)chosen=&entries.front();
        for(const auto& entry:entries)if(&entry!=chosen)report(entry.key,"Object path settings override the [units] entry "+id+" (ID key). Its other settings are ignored.");
        out->units[id]=*chosen->settings;out->keys[id]=chosen->key;
    }
    // Two different logical objects must not claim the same read path.
    std::map<std::string,std::vector<std::string>,Less> destinations;
    for(const auto& [id,settings]:out->units)if(!settings.object_path.empty())destinations[settings.object_path].push_back(id);
    for(const auto& [path,owners]:destinations){std::set<std::string,Less> distinct;for(const auto& id:owners)distinct.insert(ids.at(id));if(distinct.size()<2)continue;for(const auto& id:owners){report(out->keys.at(id),"Object key "+out->keys.at(id)+": Several objects claim "+path+". Choose a different path for each object.");out->conflicting_units[id]=out->units.at(id);out->units.erase(id);}}
    return out;
}
}
std::shared_ptr<const ResolvedObjectSettings> resolved_object_settings(const DiffConfiguration& c,const ProjectReadView& model){
    struct Cache{DiffConfiguration config;detail::ProjectReadAccess::WeakRows modules,units;std::shared_ptr<const ResolvedObjectSettings> result;};thread_local Cache cache;
    if(c.units().empty()){cache={};static const auto empty=std::make_shared<const ResolvedObjectSettings>();return empty;}
    const bool retained=detail::ProjectReadAccess::retained(model.modules()) && detail::ProjectReadAccess::retained(model.comparison_units());
    if(retained && cache.result && c==cache.config && cache.modules.matches(model.modules()) && cache.units.matches(model.comparison_units()))return cache.result;
    auto result=resolve(c,model);if(retained)cache={c,detail::ProjectReadAccess::weak_rows(model.modules()),detail::ProjectReadAccess::weak_rows(model.comparison_units()),result};return result;
}
std::optional<DiffUnitSettings> settings_for_object(const DiffConfiguration& c,std::string_view id,std::string_view path){
    struct Cache{DiffConfiguration config;std::map<std::string,std::vector<const DiffUnitSettings*>,Less> paths;Locations provenance;};thread_local Cache cache;
    if(!(cache.config==c)) {
        Cache next{c,{},locations(c)};
        for(const auto& [key,value]:next.provenance.path_values)next.paths[object_key(key)].push_back(&value);
        cache=std::move(next);
    }
    if(auto at=cache.paths.find(object_key(std::string(path)));at!=cache.paths.end() && at->second.size()==1)return *at->second.front();
    if(auto at=c.units().find(std::string(id));at!=c.units().end() && !cache.provenance.path_keys.contains(at->first))return at->second;return {};
}
std::string object_settings_path_key(std::string_view path) { return object_key(std::string(path)); }
DiffConfiguration with_diff_object_entry(const DiffConfiguration& config,std::string_view path,DiffSettingsFile target) {
    const auto key=object_settings_path_key(path);
    if(!detail::portable_path_error(key).empty())throw ValidationError("Choose an object path in the objects folder before changing its settings.");
    auto files=config.files();auto local=config.local_text();
    try {
        if(target==DiffSettingsFile::Shared)files["diff.toml"]=detail::ensure_object_settings_text(files.contains("diff.toml")?files.at("diff.toml"):std::string_view{},key);
        else local=detail::ensure_object_settings_text(local,key);
    }catch(const toml::parse_error& error){throw ValidationError(std::string(target==DiffSettingsFile::Shared?"diff.toml":".local/diff.toml")+" line "+std::to_string(error.source().begin.line)+": malformed TOML");}
    return parse_diff_configuration(files,local,nullptr,&config);
}
DiffConfiguration rekey_diff_object_settings(const DiffConfiguration& config,std::string_view old_path,std::string_view new_path,std::span<const StableId> ids,std::span<const std::string> matching_keys,const std::filesystem::path& project_root) {
    auto files=config.files();
    if(auto at=files.find("diff.toml");at!=files.end())at->second=detail::rekey_object_settings_text(at->second,old_path,new_path,ids,matching_keys);
    auto local=detail::rekey_object_settings_text(config.local_text(),old_path,new_path,ids,matching_keys);
    if(!project_root.empty()) {
        const auto rewrite=[&](std::string_view bytes,const std::string& objects) {
            const auto root=objects.empty()?project_root:resolve_settings_path(project_root,objects);
            const auto old_file=resolve_settings_path(root,old_path),new_file=resolve_settings_path(root,new_path);
            return detail::rekey_library_paths_text(bytes,project_root,old_file,new_file);
        };
        if(auto at=files.find("diff.toml");at!=files.end())at->second=rewrite(at->second,parse_diff_configuration(config.files()).rebuilt_root());
        local=rewrite(local,config.rebuilt_root());
    }
    return files==config.files() && local==config.local_text()?config:parse_diff_configuration(files,local,nullptr,&config);
}

std::vector<DiffSettingsProblem> unapplied_object_settings(const DiffConfiguration& config,const ProjectReadView& model,std::span<const std::string_view> used_units,std::span<const std::string_view> available_paths) {
    if(config.units().empty())return {};
    const auto resolved=resolved_object_settings(config,model);auto problems=resolved->problems;
    const std::unordered_set<std::string_view> used(used_units.begin(),used_units.end());
    std::map<std::string,bool> keys;
    for(const auto& [id,setting]:resolved->units){(void)setting;keys[resolved->keys.at(id)]=keys[resolved->keys.at(id)] || used.contains(id);}
    PathSuggestions suggestions;for(const auto path:available_paths)suggestions.add(path);
    for(const auto& [key,present]:keys)if(!present) {
        auto at=resolved->locations.find(key);auto problem=at==resolved->locations.end()?DiffSettingsProblem{"diff.toml",1,{}}:at->second;
        std::size_t examined=0;const auto nearest=suggestions.nearest(object_key(key),examined);
        problem.message="No object file matches "+key+"."+(nearest.empty()?" Build it or change the object path.":" Nearest object path: "+nearest+".");problem.object_key=key;problems.push_back(std::move(problem));
    }
    return problems;
}

}
