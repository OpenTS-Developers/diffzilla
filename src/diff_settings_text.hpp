#pragma once
#include "toml.hpp"
#include <string>
#include <span>
#include <filesystem>
namespace diffzilla::detail {
bool settings_comments_removed(std::string_view before,std::string_view after);
void canonical_settings(toml::table&);
toml::table settings_source_table(std::string_view);
std::string ensure_object_settings_text(std::string_view,std::string_view key);
std::string rekey_object_settings_text(std::string_view,std::string_view old_path,std::string_view new_path,std::span<const std::string> ids,std::span<const std::string> matching_keys);
std::string rekey_library_paths_text(std::string_view,const std::filesystem::path& root,const std::filesystem::path& old_file,const std::filesystem::path& new_file);
toml::table settings_for_edit(std::string_view);
std::string preserve_settings(std::string_view before,std::string_view replacement);
std::string wrap_setting_commands(std::string_view);
}
