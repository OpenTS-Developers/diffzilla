#include "diff_library_paths.hpp"
#include "input_path.hpp"
#include "input_path_metadata.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <mutex>
namespace diffzilla::diff {
namespace {
std::string utf8(const std::filesystem::path& path){const auto text=path.generic_u8string();return {reinterpret_cast<const char*>(text.data()),text.size()};}
bool same(std::string_view a,std::string_view b){return !detail::PortablePathLess{}(a,b)&&!detail::PortablePathLess{}(b,a);}
bool under(const std::filesystem::path& path,const std::filesystem::path& folder) {
    auto a=path.begin(),b=folder.begin();for(;b!=folder.end();++b,++a)if(a==path.end() || !same(utf8(*a),utf8(*b)))return false;
    return std::none_of(a,path.end(),[](const auto& part){return part=="..";});
}
std::filesystem::path without_current_parts(const std::filesystem::path& path) {
    std::filesystem::path result;for(const auto& part:path)if(part!=".")result/=part;return result;
}
bool library_extension(const std::filesystem::path& path){const auto ext=utf8(path.extension());return same(ext,".lib")||same(ext,".a");}
}
std::string library_file_key(const std::filesystem::path& file){return utf8(detail::absolute_input_selection(file).lexically_normal());}
bool network_library_path(std::string_view value) {
    if(value.starts_with("//"))return true;
#ifdef _WIN32
    if(value.size()>=3 && value[1]==':' && value[2]=='/') {
        auto root=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()),3)).wstring();
        return GetDriveTypeW(root.c_str())==DRIVE_REMOTE;
    }
#endif
    return false;
}
std::string library_paths_digest(const ProjectReadView& model) {
    if(model.diff_configuration().library_paths().empty())return {};
    detail::Sha256 hash;
    for(const auto& path:model.diff_configuration().library_paths()) {
        std::string value;
        try { value=utf8(resolve_settings_path(model.root(),path)); }
        catch(const ValidationError&) { value="unresolved:"+path; }
        hash.update(std::to_string(value.size()));hash.update(":");hash.update(value);
    }
    return hash.finish();
}
bool settings_name_library(const ProjectReadView& model,const std::filesystem::path& file) {
    const auto actual=without_current_parts(detail::absolute_input_selection(file));
    for(const auto& value:model.diff_configuration().library_paths())try {
        const auto named=without_current_parts(resolve_settings_path(model.root(),value));
        if(under(actual,named))return true;
        if(!network_library_path(value) && !network_library_path(utf8(named)) && under(detail::ordered_input_path(actual),detail::ordered_input_path(named)))return true;
    }catch(const ValidationError&){}catch(const std::filesystem::filesystem_error&){}
    return false;
}
namespace {
struct LibraryListing {
    std::uint64_t used=0;
    std::string key;
    LibraryPathFiles result;
    std::vector<std::pair<std::filesystem::path,std::filesystem::file_time_type>> directories;
    std::vector<std::filesystem::path> checked_paths;
};
std::mutex listing_mutex;
std::map<std::string,LibraryListing> listings;
std::uint64_t listing_clock=0;
}
LibraryPathFiles configured_library_files(const ProjectReadView& model,const std::filesystem::path& objects_root,
    const ImageModeOptions& options,const NativeTaskControl* control,bool allow_walk) {
    LibraryPathFiles out;const auto& config=model.diff_configuration();const auto paths=config.library_paths();
    if(paths.empty())return out;
    // One selected file never enumerates the other libraries in this project.
    const bool single=options.rebuilt_object.has_value() || options.refresh_input.has_value();
    std::string cache_key=library_paths_digest(model)+"|"+library_file_key(objects_root)+"|"+config.digest();
    for(const auto& path:paths) {
        const auto resolved=utf8(resolve_settings_path(model.root(),path));
        if(network_library_path(path) || network_library_path(resolved))cache_key+=options.library_path_allowed && options.library_path_allowed(resolved)?"|yes":"|no";
    }
    std::unique_lock lock(listing_mutex);
    const auto cached=listings.find(cache_key);
    if(!single && cached!=listings.end()) {
        auto& listing=cached->second;
        bool current=true;
        for(const auto& [path,stamp]:listing.directories) {
            detail::task_checkpoint(control);std::error_code ec;
            if(std::filesystem::last_write_time(path,ec)!=stamp || ec){current=false;break;}
        }
        if(current) {
            if(options.library_path_check)for(const auto& path:listing.checked_paths)options.library_path_check(path);
            listing.used=++listing_clock;return listing.result;
        }
    }
    if(!single && !allow_walk){out.ready=false;return out;}
    LibraryListing next;next.key=cache_key;
    std::optional<std::filesystem::path> label_root;
    for(std::size_t n=0;n<paths.size();++n) {
        detail::task_checkpoint(control);const auto& value=paths[n];
        auto source=n<config.library_path_sources().size()?config.library_path_sources()[n]:DiffSettingsProblem{"diff.toml",1,{}};
        const auto problem=[&](std::string message){auto p=source;p.message=std::move(message);out.problems.push_back(std::move(p));};
        const auto selected=resolve_settings_path(model.root(),value);
        std::optional<std::filesystem::path> single_file;
        if(single) {
            single_file =
                options.refresh_input
                    ? detail::absolute_input_selection(
                          objects_root / std::filesystem::path(std::u8string_view(
                                             reinterpret_cast<const char8_t *>(options.refresh_input->data()),
                                             options.refresh_input->size())))
                    : detail::absolute_input_selection(*options.rebuilt_object);
            if(!under(single_file->lexically_normal(),selected.lexically_normal()))continue;
        }
        if((network_library_path(value) || network_library_path(utf8(selected))) && (!options.library_path_allowed || !options.library_path_allowed(utf8(selected)))) {
            problem("Library path "+value+" needs permission on this machine before it can be read.");continue;
        }
        try {
            const auto check=[&](const std::filesystem::path& path){if(options.library_path_check)options.library_path_check(path);next.checked_paths.push_back(path);};
            check(selected);
            detail::note_path_probe(selected);std::error_code error;const auto status=std::filesystem::status(selected,error);
            if(error || !std::filesystem::exists(status)){problem("Library path "+value+" was not found. Check library_paths.");continue;}
            std::vector<std::filesystem::path> candidates;
            bool unreadable=false;
            if(single_file) {
                const auto declared=detail::ordered_input_path(selected,control?control->stop_token:std::stop_token{});
                const auto actual=detail::ordered_input_path(*single_file,control?control->stop_token:std::stop_token{});
                if(std::filesystem::is_directory(status)?!under(actual,declared):!same(library_file_key(actual),library_file_key(declared)))continue;
                candidates.push_back(actual);
            }
            else if(std::filesystem::is_regular_file(status))candidates.push_back(selected);
            else if(std::filesystem::is_directory(status)) {
                std::vector<std::filesystem::path> pending{selected};
                while(!pending.empty()) {
                    const auto directory=std::move(pending.back());pending.pop_back();
                    detail::task_checkpoint(control);check(directory);
                    try {detail::note_path_probe(directory);}catch(const ValidationError&) {unreadable=true;problem("Library folder "+value+(directory==selected?std::string{}:"/"+utf8(directory.lexically_relative(selected)))+" could not be read. No files from "+value+" are used.");continue;}
                    const auto stamp=std::filesystem::last_write_time(directory,error);
                    if(!error)next.directories.emplace_back(directory,stamp);
                    std::filesystem::directory_iterator entries(directory,error),end;
                    if(error){unreadable=true;problem("Library folder "+value+(directory==selected?std::string{}:"/"+utf8(directory.lexically_relative(selected)))+" could not be read. No files from "+value+" are used.");continue;}
                    for(;entries!=end;entries.increment(error)) {
                        detail::task_checkpoint(control);
                        if(error)break;
                        const auto entry=entries->path();check(entry);
                        const auto entry_status=entries->status(error);
                        if(error){unreadable=true;problem("Library path "+utf8(entry)+" could not be read. No files from "+value+" are used.");error.clear();continue;}
                        if(std::filesystem::is_directory(entry_status))pending.push_back(entry);
                        else if(std::filesystem::is_regular_file(entry_status) && library_extension(entry))candidates.push_back(entry);
                    }
                    if(error){unreadable=true;problem("Library folder "+value+(directory==selected?std::string{}:"/"+utf8(directory.lexically_relative(selected)))+" could not be read. No files from "+value+" are used.");}
                }
                if(!unreadable && candidates.empty())problem("Library folder "+value+" contains no library files. Check library_paths.");
            } else problem("Library path "+value+" is not a file or folder. Check library_paths.");
            if(unreadable)continue;
            for(const auto& file:candidates) {
                check(file);
                const auto absolute=detail::ordered_input_path(file,control?control->stop_token:std::stop_token{});
                const auto key=library_file_key(absolute);
                if(std::filesystem::is_regular_file(status) && out.in_folder.erase(key))out.sources[key]=source;
                if(out.named.contains(key))continue;
                if(std::filesystem::is_directory(status) && !options.rebuilt_object)out.in_folder.emplace(key,value);
                if(!label_root)label_root=detail::ordered_input_path(detail::absolute_input_selection(objects_root),control?control->stop_token:std::stop_token{});
                auto relative=absolute.lexically_relative(*label_root);
                out.named.insert(key);out.files.emplace_back(absolute,utf8(relative.empty()?absolute:relative));out.sources[key]=source;
                if(std::filesystem::is_regular_file(status)) {const auto stamp=std::filesystem::last_write_time(selected,error);if(!error)next.directories.emplace_back(selected,stamp);}
            }
        }catch(const std::filesystem::filesystem_error& error){problem("Library path "+value+" could not be read: "+error.code().message()+". Check library_paths.");}
        catch(const ValidationError& error){if(options.library_path_check)throw;problem("Library path "+value+" could not be read: "+std::string(error.what())+". Check library_paths.");}
    }
    if(!single && out.problems.empty()) {
        next.result=out;next.used=++listing_clock;listings[cache_key]=std::move(next);
        // Bound the number of historical listings, never the files in a listing.
        if(listings.size()>8)listings.erase(std::min_element(listings.begin(),listings.end(),[](const auto& a,const auto& b){return a.second.used<b.second.used;}));
    }
    return out;
}
}
