#include "diff_settings_hand.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include <algorithm>
#include <vector>
#include <sstream>
#include <map>
namespace diffzilla::detail {
namespace {
void need(bool condition, const std::string& message) { if (!condition) throw ValidationError(message); }
std::string text(const toml::node& node,std::size_t maximum=4096) {
    const auto value=node.value<std::string>();need(value.has_value() && !value->empty() && value->size()<=maximum,"Enter text from 1 to "+std::to_string(maximum)+" bytes.");return *value;
}
struct Reader {
    DiffSettingsFile file;
    const SettingsProblemSink& sink;
    const std::map<std::string, std::pair<std::string,std::size_t>>& related;
    const std::map<std::string,std::string>& spellings;
    void report(std::size_t line, const std::string& message,
                DiffSettingsProblemCode code = DiffSettingsProblemCode::Other) const {
        sink(line, message, code);
    }
    std::string written(std::string key) const {
        if(const auto at=spellings.find(key);at!=spellings.end())return at->second;
        for(auto n=key.find_last_of('.');n!=key.npos;n=n?key.find_last_of('.',n-1):key.npos)
            if(const auto at=spellings.find(key.substr(0,n));at!=spellings.end())return at->second+key.substr(n);
        return key;
    }
    void clean(toml::table& into, const std::string& scope) {
                std::vector<std::string> allowed;
                if (scope.empty()) allowed = {"objects_folder", "source_folder", "schema_version", "source_root", "rebuilt_root", "units", "criteria", "padding", "masks", "build", "linked", "original", "library_paths"};
                else if (scope == "build") allowed = {"all", "unit", "command", "run_in", "object_command", "timeout_minutes", "environment"};
                else if (scope == "build.environment") allowed = {"toolchain", "root"};
                else if (scope == "build.all" || scope == "build.unit") allowed = {"program", "arguments", "directory"};
                else if (scope == "criteria") allowed = {"name", "mapped_address", "data_value", "addend", "storage", "type", "relax_externals"};
                else if (scope == "linked") allowed = {"exe", "map", "image_path", "map_path", "inputs_path", "resource_inputs_path"};
                else if (scope == "masks") allowed = {"enabled", "confirmation_bytes", "rules"};
                else if (scope == "masks.rules") { for (std::size_t i=0; i<diff_mask_rule_count; ++i) allowed.emplace_back(diff_mask_rule_name(static_cast<DiffMaskRule>(i))); allowed.emplace_back("confirmed_large"); }
                else if (scope.starts_with("units.")) allowed = {"path", "source", "object_path", "source_path", "type_pdb_path", "complete", "build_command"};
                std::vector<std::string> remove;
                for (auto& [key, node] : into) {
                    const std::string name(key.str());
                    const auto internal = scope.empty() ? name : scope + "." + name;
                    const auto full = written(internal);
                    const auto line = key.source().begin.line ? key.source().begin.line : node.source().begin.line;
                    try {
                        if (scope != "units" && std::ranges::find(allowed, name) == allowed.end()) {
                            std::string nearest; std::size_t best = 3;
                            for (const auto& candidate : allowed) {
                                const auto distance = [](std::string_view a, std::string_view b) {
                                    std::vector<std::size_t> row(b.size()+1); for(std::size_t i=0;i<row.size();++i)row[i]=i;
                                    for(std::size_t i=0;i<a.size();++i) {auto prev=row[0];row[0]=i+1;for(std::size_t j=0;j<b.size();++j){auto old=row[j+1];row[j+1]=std::min({row[j+1]+1,row[j]+1,prev+(a[i]!=b[j])});prev=old;}} return row.back();
                                };
                                auto d = distance(name, candidate);
                                if (candidate.ends_with("_folder")) d = std::min(d, distance(name, std::string_view(candidate).substr(0,candidate.size()-7)));
                                if(d<best){best=d;nearest=candidate;}
                            }
                            const auto related_name=scope.empty()?nearest:scope+"."+nearest;
                            if (const auto old=related.find(related_name); !nearest.empty() && old!=related.end())
                                report(old->second.second,"Setting "+old->second.first+" is also present. Check it when fixing "+name+".");
                            throw ValidationError("no setting named " + name + "." + (nearest.empty() ? "" : " Did you mean " + nearest + "?"));
                        }
                        
                        if (internal == "build.environment" && file == DiffSettingsFile::Shared) {
                            // Install roots differ between machines. A Shared value is set aside, not the build commands.
                            report(line, full + ": set the toolchain in .local/diff.toml (This machine). This value is not used.");
                            remove.push_back(name);
                            continue;
                        }
                        const bool container = internal == "build" || internal == "build.all" || internal == "build.unit" || internal == "build.environment" || internal == "units" || internal == "criteria" || internal == "linked" || internal == "masks" || internal == "masks.rules" || scope == "units";
                        if (container) { need(node.is_table(), full + " must be a table"); clean(*node.as_table(), internal); }
                        else if (name == "schema_version") {}
                        else if (full == "library_paths") {
                            need(node.is_array(),full+" must be an array");auto& paths=*node.as_array();
                            for(std::size_t n=0;n<paths.size();) {
                                try{(void)settings_path(text(paths[n]),file);++n;}
                                catch(const ValidationError& error){report(paths[n].source().begin.line,"library_paths: "+std::string(error.what()));paths.erase(paths.cbegin()+static_cast<std::ptrdiff_t>(n));}
                            }
                        }
                        else if (scope == "criteria" || name == "complete" || name == "enabled" || (scope == "masks.rules" && name != "confirmed_large")) need(node.is_boolean(), full + " must be boolean");
                        else if (name == "confirmation_bytes") {
                            need(node.is_integer() && node.value<std::int64_t>().value_or(0)>0, full + " must be a positive integer");
                            validate_diff_mask_policy({true, static_cast<std::uint64_t>(node.value<std::int64_t>().value())});
                        }
                        else if (name == "arguments") need(node.is_array(), full + " must be an array");
                        else if (internal == "build.run_in" && node.value<std::string>() == std::string{}) {}
                        else if (name == "command" || internal == "build.object_command" || name == "build_command") (void)text(node,32000);
                        else if (internal == "build.timeout_minutes") {
                            const auto minutes = node.value<std::int64_t>();
                            need(node.is_integer() && minutes && *minutes >= 1 && *minutes <= 1440, full + " must be a whole number from 1 to 1440");
                        }
                        else if (internal == "build.environment.toolchain") {
                            check_build_toolchain(text(node), full);
                        }
                        else if (name == "confirmed_large") {
                            need(node.is_array(), full + " must be an array");
                            auto &entries = *node.as_array();
                            need(entries.size() <= diff_mask_rule_count, "invalid rule acknowledgments");
                            std::vector<std::string> seen;
                            for (std::size_t n = 0; n < entries.size();) {
                                try {
                                    const auto value = text(entries[n]);
                                    bool known = false;
                                    for (std::size_t i = 0; i < diff_mask_rule_count; ++i)
                                        known = known || value == diff_mask_rule_name(static_cast<DiffMaskRule>(i));
                                    need(known, "unknown acknowledged rule");
                                    need(std::ranges::find(seen, value) == seen.end(), "duplicate rule acknowledgment");
                                    seen.push_back(value);
                                    ++n;
                                } catch (const ValidationError &error) {
                                    report(entries[n].source().begin.line, full + ": " + error.what());
                                    entries.erase(entries.cbegin() + static_cast<std::ptrdiff_t>(n));
                                }
                            }
                        }
                        else if (name == "padding") { const auto value=text(node);need(value=="ignore" || value=="report" || value=="objdiff", "invalid padding policy"); }
                        else (void)settings_path(text(node), file);
                    } catch(const ValidationError& error) {
                        report(line, full + ": " + error.what(), internal == "padding"
                            ? DiffSettingsProblemCode::InvalidPadding : DiffSettingsProblemCode::Other);
                        if(internal!="build" && !internal.starts_with("build."))remove.push_back(name);
                    }
                }
                for(const auto& key:remove) into.erase(key);
    }
};
}
void check_build_toolchain(std::string_view value, const std::string& setting) {
    need(!watcom_id(value), setting + " cannot be " + std::string(value) + ": diffzilla does not know the variables of a Watcom "
         "installation yet. Remove build.environment and set them in the build command.");
    need(value == "msvc6" || value == "msvc5", setting + " must be msvc6 or msvc5");
}
void sanitize_hand_settings(toml::table& table, DiffSettingsFile file, const SettingsProblemSink& sink) {
    const auto report = [&](std::size_t line, const std::string& message) {
        sink(line, message, DiffSettingsProblemCode::Other);
    };
    std::map<std::string,std::pair<std::string,std::size_t>> related;
    std::map<std::string,std::string> spellings;
    for(const auto& [new_name,old_name]:{std::pair{"objects_folder","rebuilt_root"},{"source_folder","source_root"}})
        if(table.contains(new_name))spellings[old_name]=new_name;
    if(const auto* linked=table["linked"].as_table())for(const auto& [new_name,old_name]:{std::pair{"exe","image_path"},{"map","map_path"}})
        if(linked->contains(new_name))spellings["linked."+std::string(old_name)]="linked."+std::string(new_name);
    for(const auto root:{"units","objects"})if(const auto* entries=table[root].as_table())for(const auto& [key,node]:*entries) {
        const auto internal="units."+std::string(key.str()),written=std::string(root)+"."+std::string(key.str());spellings[internal]=written;
        if(const auto* entry=node.as_table())for(const auto& [field,value]:*entry) {
            (void)value;auto canonical=std::string(field.str());if(canonical=="path")canonical="object_path";if(canonical=="source")canonical="source_path";
            if(field.str()=="object_path" && entry->contains("path"))continue;
            if(field.str()=="source_path" && entry->contains("source"))continue;
            spellings[internal+"."+canonical]=written+"."+std::string(field.str());
        }
    }
    const auto remember=[&](const toml::table& into,const std::string& prefix,std::string_view name,std::string_view old) {
        if(const auto* node=into.get(old))related[prefix+std::string(name)]={std::string(old),node->source().begin.line};
    };
    remember(table,"","objects_folder","rebuilt_root");remember(table,"","source_folder","source_root");
    if(const auto* linked=table["linked"].as_table()){remember(*linked,"linked.","exe","image_path");remember(*linked,"linked.","map","map_path");}
    for(const auto root:{"units","objects"})if(const auto* units=table[root].as_table())for(const auto& [key,value]:*units)
        if(const auto* entry=value.as_table()){const auto prefix="units."+std::string(key.str())+".";remember(*entry,prefix,"path","object_path");remember(*entry,prefix,"source","source_path");}
            const auto alias = [&](toml::table& into, std::string_view name, std::string_view old) {
                if (into.contains(name)) {
                    if (into.contains(old)) {
                        report(into.get(name)->source().begin.line, "Both " + std::string(name) + " and " + std::string(old) + " are set. " + std::string(name) + " wins.");
                        report(into.get(old)->source().begin.line, std::string(old) + " is ignored because " + std::string(name) + " is set.");
                    }
                    into.get(name)->visit([&](auto& value){into.insert_or_assign(old,std::move(value));}); into.erase(name);
                }
            };
            alias(table, "objects_folder", "rebuilt_root"); alias(table, "source_folder", "source_root");
            if(auto* objects=table["objects"].as_table())if(auto* units=table["units"].as_table()) {
                report(objects->source().begin.line,"Both objects and units are set. Check keys that claim the same object.");
                report(units->source().begin.line,"The units table is also present. Object path keys win over ID keys.");
                for(auto& [key,value]:*units)if(!objects->contains(key))value.visit([&](auto& node){objects->insert(key,std::move(node));});
                table.erase("units");
            }
            alias(table, "objects", "units");
            if (auto* linked = table["linked"].as_table()) { alias(*linked, "exe", "image_path"); alias(*linked, "map", "map_path"); }
            if (auto* units = table["units"].as_table()) for (auto& [key, value] : *units) {
                (void)key;
                if (auto* entry = value.as_table()) { alias(*entry, "path", "object_path"); alias(*entry, "source", "source_path"); }
            }
    Reader{file,sink,related,spellings}.clean(table, "");
}
std::string keep_setting_spelling(std::string_view replacement,std::string_view before)
{
    auto table=toml::parse(replacement);
    auto old=before.empty()?toml::table{}:toml::parse(before);
    const auto equal_nodes=[](const toml::node& a,const toml::node& b){std::ostringstream left,right; left.exceptions(std::ios::badbit | std::ios::failbit); right.exceptions(std::ios::badbit | std::ios::failbit);left<<toml::toml_formatter{a};right<<toml::toml_formatter{b};return left.str()==right.str();};
    const auto keep=[&](toml::table& into,const toml::table& original,std::string_view name,std::string_view legacy){
        if(!original.contains(name) || !into.contains(legacy))return;
        if(!original.contains(legacy) || !equal_nodes(*into.get(legacy),*original.get(legacy)))into.insert_or_assign(name,*into.get(legacy));
        if(original.contains(legacy))into.insert_or_assign(legacy,*original.get(legacy));else into.erase(legacy);
    };
    bool new_names=false;
    const auto add_name=[&](toml::table& into,const toml::table& original,std::string_view name,std::string_view legacy){
        if(!original.contains(name) && !original.contains(legacy) && into.contains(legacy)){into.insert_or_assign(name,*into.get(legacy));into.erase(legacy);new_names=true;}
    };
    add_name(table,old,"objects_folder","rebuilt_root");add_name(table,old,"source_folder","source_root");
    keep(table,old,"objects_folder","rebuilt_root");keep(table,old,"source_folder","source_root");
    if(auto* linked=table["linked"].as_table())if(auto* original=old["linked"].as_table()){
        keep(*linked,*original,"exe","image_path");keep(*linked,*original,"map","map_path");
    }
    if(auto* linked=table["linked"].as_table()) {
        const toml::table empty;
        const auto* original=old["linked"].as_table();
        add_name(*linked,original?*original:empty,"exe","image_path");add_name(*linked,original?*original:empty,"map","map_path");
    }
    bool new_objects=false;
    if(auto* original=old["objects"].as_table())if(auto* units=table["units"].as_table()){
        if(!table["objects"].is_table())table.insert_or_assign("objects",toml::table{});
        auto* objects=table["objects"].as_table();
        const auto* old_units=old["units"].as_table();
        auto retained_units=old_units?*old_units:toml::table{};
        for(const auto& [key,value]:*units){
            if(old_units && old_units->contains(key) && !original->contains(key)) {
                retained_units.insert_or_assign(key,value);
                if(auto* entry=retained_units[key].as_table())if(const auto* before_entry=old_units->get_as<toml::table>(key)) {
                    keep(*entry,*before_entry,"path","object_path");keep(*entry,*before_entry,"source","source_path");
                }
                continue;
            }
            auto* object=objects->get_as<toml::table>(key);
            if(!object){objects->insert_or_assign(key,toml::table{});object=objects->get_as<toml::table>(key);new_objects=new_objects || !original->contains(key);}
            if(auto* entry=value.as_table())for(const auto& [field,node]:*entry){
                std::string name(field.str());if(name=="object_path")name="path";if(name=="source_path")name="source";object->insert_or_assign(name,node);
            }
        }
        if(old_units)table.insert_or_assign("units",std::move(retained_units));else table.erase("units");
        (void)original;
    }
    if(new_objects || new_names)table.insert_or_assign("schema_version",2);
    else if(old.contains("schema_version"))table.insert_or_assign("schema_version",*old.get("schema_version"));
    else if(!before.empty())table.erase("schema_version");
    std::ostringstream out; out.exceptions(std::ios::badbit | std::ios::failbit);out<<table<<'\n';return out.str();
}

}
