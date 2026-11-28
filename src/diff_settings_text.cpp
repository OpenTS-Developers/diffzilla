#include "diff_settings_text.hpp"
#include "diffzilla/diff_settings.hpp"
#include <algorithm>
#include <map>
#include <sstream>
#include <vector>
#include "portable_path.hpp"
namespace diffzilla::detail {
namespace {
std::string normalized_settings(std::string_view bytes) {
    if(bytes.starts_with("\xef\xbb\xbf"))bytes.remove_prefix(3);
    std::string result;
    for(std::size_t i=0;i<bytes.size();++i){if(bytes[i]=='\r' && i+1<bytes.size() && bytes[i+1]=='\n')continue;result+=bytes[i];}
    return result;
}
struct SourceText {
    std::string bytes;
    std::vector<std::size_t> lines{0},raw_lines;
    std::string_view original;
    explicit SourceText(std::string_view raw):bytes(normalized_settings(raw)),original(raw) {
        raw_lines.push_back(raw.starts_with("\xef\xbb\xbf")?3:0);
        for(std::size_t i=0;i<raw.size();++i)if(raw[i]=='\n')raw_lines.push_back(i+1);
        for(std::size_t i=0;i<bytes.size();++i)if(bytes[i]=='\n')lines.push_back(i+1);
    }
    std::size_t raw_offset(std::size_t at) const {
        const auto line=static_cast<std::size_t>(std::upper_bound(lines.begin(),lines.end(),at)-lines.begin()-1);
        return raw_lines[line]+at-lines[line];
    }
    std::string fragment(std::string_view text) const {
        const auto end=original.find('\n');const bool crlf=end!=original.npos && end && original[end-1]=='\r';
        std::string result;for(char c:text){if(c=='\n' && crlf)result+='\r';result+=c;}return result;
    }
    std::size_t offset(toml::source_position p) const {
        if(!p.line || p.line>lines.size())return 0;
        auto at=lines[p.line-1];
        for(unsigned col=1;col<p.column && at<bytes.size();++col){++at;while(at<bytes.size() && (static_cast<unsigned char>(bytes[at])&0xc0)==0x80)++at;}
        return at;
    }
};
std::string scalar_text(const toml::node& node) {
    std::ostringstream out; out.exceptions(std::ios::badbit | std::ios::failbit);out<<toml::toml_formatter{node};return out.str();
}
std::string command_text(std::string_view raw) {
    std::string value="\"\"\"\n";std::size_t width=0;
    for(std::size_t n=0;n<raw.size();++n) {
        const auto c=static_cast<unsigned char>(raw[n]);
        const std::string token=c==' '?"\\u0020":c=='\\'?"\\\\":c=='\"'?"\\\"":std::string(1,static_cast<char>(c));
        value+=token;width+=token.size();
        if(width>=1000 && (n+1==raw.size() || (static_cast<unsigned char>(raw[n+1])&0xc0)!=0x80)){value+="\\\n";width=0;}
    }
    return value+"\"\"\"";
}
using SettingKey=std::vector<std::string>;
using SettingLeaves=std::map<SettingKey,const toml::node*>;
std::string setting_text(const SettingKey& key,const toml::node& node) {
    const auto* string=node.as_string();
    return key==SettingKey{"build","command"} && string && string->get().size()>2000?command_text(string->get()):scalar_text(node);
}
void setting_leaves(const toml::table& table,SettingLeaves& leaves,SettingKey key={}) {
    for(const auto& [name,node]:table){auto path=key;path.emplace_back(name.str());if(node.is_table())setting_leaves(*node.as_table(),leaves,std::move(path));else leaves.emplace(std::move(path),&node);}
}
SettingKey spelling_key(SettingKey key,const toml::table& spelling) {
    if(key.front()=="source_root" && spelling.contains("source_folder"))key.front()="source_folder";
    if(key.front()=="rebuilt_root" && spelling.contains("objects_folder"))key.front()="objects_folder";
    if(key.front()=="linked" && key.size()==2)if(const auto* linked=spelling["linked"].as_table()){
        if(key[1]=="image_path" && linked->contains("exe"))key[1]="exe";
        if(key[1]=="map_path" && linked->contains("map"))key[1]="map";
    }
    if(key.front()=="units" && spelling["objects"].is_table()) {
        key.front()="objects";
        if(key.size()==3){if(key[2]=="object_path")key[2]="path";if(key[2]=="source_path")key[2]="source";}
    }
    return key;
}
}
void canonical_settings(toml::table& table) {
    const auto alias=[](toml::table& into,std::string_view name,std::string_view old) {
        if(auto* node=into.get(name)){node->visit([&](auto& value){into.insert_or_assign(old,std::move(value));});into.erase(name);}
    };
    if(auto* objects=table["objects"].as_table())if(auto* units=table["units"].as_table())for(auto& [key,value]:*units)
        if(!objects->contains(key))value.visit([&](auto& node){objects->insert(key,std::move(node));});
    alias(table,"objects_folder","rebuilt_root");alias(table,"source_folder","source_root");alias(table,"objects","units");
    if(auto* linked=table["linked"].as_table()){alias(*linked,"exe","image_path");alias(*linked,"map","map_path");}
    if(auto* units=table["units"].as_table())for(auto& [key,value]:*units){(void)key;if(auto* entry=value.as_table()){alias(*entry,"path","object_path");alias(*entry,"source","source_path");}}
}
toml::table settings_source_table(std::string_view bytes) { return toml::parse(normalized_settings(bytes)); }
toml::table settings_for_edit(std::string_view bytes) {
    auto table=toml::parse(normalized_settings(bytes));canonical_settings(table);return table;
}
std::string wrap_setting_commands(std::string_view bytes) {
    const SourceText source(bytes);const auto table=toml::parse(source.bytes);const auto* build=table["build"].as_table();
    const auto* command=build?(*build)["command"].as_string():nullptr;
    if(!command || command->get().size()<=2000)return std::string(bytes);
    const auto begin=source.raw_offset(source.offset(command->source().begin)),end=source.raw_offset(source.offset(command->source().end));
    auto result=std::string(bytes);result.replace(begin,end-begin,source.fragment(command_text(command->get())));return result;
}
std::string preserve_settings(std::string_view before,std::string_view replacement) {
    if(before.empty())return std::string(replacement);
    try {
        auto old=settings_for_edit(before),desired=settings_for_edit(replacement);
        auto spelling=toml::parse(normalized_settings(replacement));
        if(!old.contains("schema_version") && desired["schema_version"].value_or(std::int64_t{0})!=2)desired.erase("schema_version");
        SettingLeaves a,b;setting_leaves(old,a);setting_leaves(desired,b);
        const SourceText source(before);const auto& text=source.bytes;
        struct Patch{std::size_t begin,end;std::string text;};std::vector<Patch> patches;
        for(const auto& [key,node]:a) {
            const auto next=b.find(key);
            if(next!=b.end() && scalar_text(*node)==scalar_text(*next->second))continue;
            if(node->is_array() || (next!=b.end() && next->second->is_array()))return std::string(replacement);
            auto begin=source.offset(node->source().begin),end=source.offset(node->source().end);
            if(next!=b.end())patches.push_back({begin,end,setting_text(key,*next->second)});
            else {
                begin=text.rfind('\n',begin);begin=begin==text.npos?0:begin+1;
                auto tail=text.find('\n',end);if(tail==text.npos)tail=text.size();
                const auto comment=text.find('#',end);
                if(comment<tail)patches.push_back({begin,comment,{}});
                else patches.push_back({begin,tail<text.size()?tail+1:tail,{}});
            }
        }
        std::map<SettingKey,std::size_t> groups;
        for(const auto& [key,node]:b)if(!a.contains(key)) {
            if(node->is_array())return std::string(replacement);
            auto parent=key;parent.pop_back();const auto display=spelling_key(key,spelling);
            const auto assignment=scalar_text(toml::value<std::string>{display.back()})+" = "+setting_text(key,*node)+"\n";
            if(auto group=groups.find(parent);group!=groups.end()){patches[group->second].text+=assignment;continue;}
            const toml::table* into=&old;
            for(const auto& part:parent){into=into?into->get_as<toml::table>(part):nullptr;if(!into)break;}
            auto at=text.size();std::string insertion;
            if(parent.empty()) {
                at=text.find('[');if(at==text.npos)at=text.size();else{auto line=text.rfind('\n',at);at=line==text.npos?0:line+1;}
            } else if(into) {
                at=source.offset(into->source().end);auto line=text.find('\n',at);at=line==text.npos?text.size():line+1;
            } else {
                insertion="\n[";
                for(std::size_t n=0;n+1<display.size();++n){if(n)insertion+='.';insertion+=scalar_text(toml::value<std::string>{display[n]});}
                insertion+="]\n";
            }
            if(at && text[at-1]!='\n')insertion.insert(0,"\n");
            insertion+=assignment;groups[parent]=patches.size();patches.push_back({at,at,std::move(insertion)});
        }
        std::ranges::stable_sort(patches,[](const auto& x,const auto& y){return x.begin>y.begin;});
        auto result=text;
        for(const auto& patch:patches)result.replace(patch.begin,patch.end-patch.begin,patch.text);
        if(settings_for_edit(result)!=desired)return std::string(replacement);
        result=before;
        for(const auto& patch:patches)result.replace(source.raw_offset(patch.begin),source.raw_offset(patch.end)-source.raw_offset(patch.begin),source.fragment(patch.text));
        return result;
    }catch(const toml::parse_error&){return std::string(replacement);}
}
namespace {
std::map<std::string,std::size_t> comments(std::string_view bytes) {
    const SourceText source(bytes);auto table=toml::parse(source.bytes);
    std::vector<std::pair<std::size_t,std::size_t>> tokens;
    const auto visit=[&](auto&& self,const toml::node& node)->void {
        if(const auto* object=node.as_table())for(const auto& [key,value]:*object){tokens.emplace_back(source.offset(key.source().begin),source.offset(key.source().end));self(self,value);}
        else if(const auto* array=node.as_array())for(const auto& value:*array)self(self,value);
        else tokens.emplace_back(source.offset(node.source().begin),source.offset(node.source().end));
    };
    visit(visit,table);std::ranges::sort(tokens);
    std::size_t token=0;std::map<std::string,std::size_t> result;
    for(std::size_t at=0;at<source.bytes.size();++at) {
        while(token<tokens.size() && tokens[token].second<=at)++token;
        if(token<tokens.size() && tokens[token].first<=at){at=tokens[token].second-1;continue;}
        if(source.bytes[at]!='#')continue;
        const auto end=source.bytes.find('\n',at);++result[source.bytes.substr(at,end==source.bytes.npos?source.bytes.size()-at:end-at)];
        at=end==source.bytes.npos?source.bytes.size():end;
    }
    return result;
}
}
bool settings_comments_removed(std::string_view before,std::string_view after) {
    if(before==after || before.find('#')==before.npos)return false;
    try {
        const auto old=comments(before),now=comments(after);
        for(const auto& [comment,count]:old){auto at=now.find(comment);if(at==now.end() || at->second<count)return true;}
    }catch(const toml::parse_error&){}
    return false;
}
std::string ensure_object_settings_text(std::string_view bytes,std::string_view key) {
    const SourceText source(bytes);auto table=toml::parse(source.bytes);
    for(const auto root:{"objects","units"})if(const auto* entries=table[root].as_table())if(entries->contains(key))return std::string(bytes);
    if(table.contains("objects") && !table["objects"].is_table())throw ValidationError("objects must be a table");
    auto result=std::string(bytes);
    if(const auto* version=table.get("schema_version"))result.replace(source.raw_offset(source.offset(version->source().begin)),source.raw_offset(source.offset(version->source().end))-source.raw_offset(source.offset(version->source().begin)),"2");
    else result.insert(source.raw_offset(0),source.fragment("schema_version = 2\n"));
    if(!result.empty() && result.back()!='\n')result+=source.fragment("\n");
    result+=source.fragment("\n[objects."+scalar_text(toml::value<std::string>{key})+"]\n");
    (void)toml::parse(normalized_settings(result));return result;
}
std::string rekey_object_settings_text(std::string_view bytes,std::string_view old_path,std::string_view new_path,std::span<const std::string> ids,std::span<const std::string> matching_keys) {
    if(bytes.empty() || old_path==new_path)return std::string(bytes);
    const auto same=[](std::string_view a,std::string_view b){return !PortablePathLess{}(a,b) && !PortablePathLess{}(b,a);};
    const auto key=[&](std::string value){std::replace(value.begin(),value.end(),'\\','/');while(value.starts_with("./"))value.erase(0,2);if(value.size()>=4 && same(std::string_view(value).substr(value.size()-4),".obj"))value.resize(value.size()-4);return value;};
    const SourceText source(bytes);toml::table table;try{table=toml::parse(source.bytes);}catch(const toml::parse_error&){return std::string(bytes);}
    struct Patch{std::size_t begin,end;std::string value;};std::vector<Patch> patches;
    for(const auto root:{"objects","units"})if(const auto* entries=table[root].as_table())for(const auto& [name,node]:*entries) {
        (void)node;
        if(std::string_view(root)=="units" && std::ranges::find(ids,name.str())!=ids.end())continue;
        if(!same(key(std::string(name.str())),key(std::string(old_path))) && std::ranges::find(matching_keys,name.str())==matching_keys.end())continue;
        auto replacement=key(std::string(new_path));
        if(name.str().size()>=4 && same(name.str().substr(name.str().size()-4),".obj"))replacement=std::string(new_path);
        if(name.str().find_first_of("/\\")!=std::string_view::npos && replacement.find_first_of("/\\")==std::string::npos)replacement="./"+replacement;
        for(const auto& [other,value]:*entries)if(other.str()!=name.str() && same(key(std::string(other.str())),key(replacement))) {
            (void)value;throw ValidationError("Object settings already name "+replacement+".");
        }
        auto flags=toml::toml_formatter::default_flags;
        if(source.bytes[source.offset(name.source().begin)]=='"')flags=flags&~toml::format_flags::allow_literal_strings;
        std::ostringstream encoded; encoded.exceptions(std::ios::badbit | std::ios::failbit);encoded<<toml::toml_formatter{toml::value<std::string>{replacement},flags};
        patches.push_back({source.offset(name.source().begin),source.offset(name.source().end),encoded.str()});
    }
    if(patches.empty())return std::string(bytes);
    std::ranges::sort(patches,[](const auto& a,const auto& b){return a.begin>b.begin;});auto result=std::string(bytes);
    for(const auto& patch:patches)result.replace(source.raw_offset(patch.begin),source.raw_offset(patch.end)-source.raw_offset(patch.begin),patch.value);
    (void)toml::parse(normalized_settings(result));return result;
}

std::string rekey_library_paths_text(std::string_view bytes,const std::filesystem::path& root,const std::filesystem::path& old_file,const std::filesystem::path& new_file) {
    if(bytes.empty())return std::string(bytes);const SourceText source(bytes);toml::table table;try{table=toml::parse(source.bytes);}catch(const toml::parse_error&){return std::string(bytes);}
    const auto* paths=table["library_paths"].as_array();if(!paths)return std::string(bytes);
    struct Patch{std::size_t begin,end;std::string value;};std::vector<Patch> patches;
    const auto text=[](const auto& path){const auto u=path.generic_u8string();return std::string(reinterpret_cast<const char*>(u.data()),u.size());};
    const auto same=[](std::string_view a,std::string_view b){return !PortablePathLess{}(a,b)&&!PortablePathLess{}(b,a);};
    const auto without_current=[](const auto& path){std::filesystem::path result;for(const auto& item:path)if(item!=".")result/=item;return result;};
    const auto old_declared=without_current(old_file),new_declared=without_current(new_file);
    for(const auto& node:*paths)if(const auto value=node.value<std::string>()) {
        try{(void)settings_path(*value,DiffSettingsFile::ThisMachine);}catch(const ValidationError&){continue;}
        const auto relative=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value->data()),value->size()));if(relative.is_absolute())continue;
        const auto actual=without_current(root/relative);std::filesystem::path replacement;
        if(same(text(actual),text(old_declared)))replacement=new_declared;
        if(replacement.empty())continue;replacement=replacement.lexically_relative(without_current(root));
        if(replacement.empty()||same(text(without_current(relative)),text(replacement)))continue;
        patches.push_back({source.offset(node.source().begin),source.offset(node.source().end),scalar_text(toml::value<std::string>{text(replacement)})});
    }
    auto result=std::string(bytes);std::ranges::sort(patches,[](const auto& a,const auto& b){return a.begin>b.begin;});
    for(const auto& patch:patches)result.replace(source.raw_offset(patch.begin),source.raw_offset(patch.end)-source.raw_offset(patch.begin),patch.value);
    return result;
}

}
