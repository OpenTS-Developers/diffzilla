#pragma once
#include "diff_image_mode.hpp"
#include "portable_path.hpp"
#include <set>
namespace diffzilla::diff {
struct LibraryPathFiles {
    bool ready = true;
    std::vector<std::pair<std::filesystem::path,std::string>> files;
    std::set<std::string,detail::PortablePathLess> named;
    std::map<std::string,DiffSettingsProblem,detail::PortablePathLess> sources;
    // Files found by walking a listed folder, with that library_paths entry. A file listed by its own path is not here.
    std::map<std::string,std::string,detail::PortablePathLess> in_folder;
    std::vector<DiffSettingsProblem> problems;
};
bool network_library_path(std::string_view);
std::string library_paths_digest(const ProjectReadView&);
bool settings_name_library(const ProjectReadView&,const std::filesystem::path&);
LibraryPathFiles configured_library_files(const ProjectReadView&,const std::filesystem::path& objects_root,
    const ImageModeOptions&,const NativeTaskControl*, bool allow_walk = true);
std::string library_file_key(const std::filesystem::path&);
}
