#pragma once
#include "diffzilla/diff_settings.hpp"
#include <optional>
namespace diffzilla {
class ProjectReadView;
struct ResolvedObjectSettings {
    std::map<StableId,DiffUnitSettings> units;
    // Claims retained only to report ambiguous inputs; these settings are never applied.
    std::map<StableId,DiffUnitSettings> conflicting_units;
    std::map<StableId,std::string> keys;
    std::map<std::string,DiffSettingsProblem> locations;
    std::vector<DiffSettingsProblem> problems;
    std::vector<std::size_t> unmatched_problem_indices;
    std::size_t objects_indexed=0,keys_looked_up=0,nearest_paths_examined=0;
};
// Path keys win over ID keys for the same object. The ignored ID key is reported.
std::shared_ptr<const ResolvedObjectSettings> resolved_object_settings(const DiffConfiguration&,const ProjectReadView&);
// Exact path lookup for build requests that carry one object, without a project view.
std::optional<DiffUnitSettings> settings_for_object(const DiffConfiguration&,std::string_view id,std::string_view path);
std::string object_settings_path_key(std::string_view path);
DiffConfiguration with_diff_object_entry(const DiffConfiguration&,std::string_view path,DiffSettingsFile);
std::vector<DiffSettingsProblem> unapplied_object_settings(const DiffConfiguration&,const ProjectReadView&,std::span<const std::string_view> used_units,std::span<const std::string_view> available_paths);
DiffConfiguration rekey_diff_object_settings(const DiffConfiguration&,std::string_view old_path,std::string_view new_path,std::span<const StableId> ids,std::span<const std::string> matching_keys={},const std::filesystem::path& project_root={});
}
