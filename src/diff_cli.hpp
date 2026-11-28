#pragma once

#include "diffzilla/project.hpp"
#include <functional>
#include <map>

namespace diffzilla::detail {
int run_package_report_cli(const std::filesystem::path&, const std::map<std::string, std::string>& options);
int run_package_diff_cli(const std::filesystem::path&, const std::map<std::string, std::string>& options);
int run_diff_report_cli(const ProjectSnapshot&, const std::map<std::string,std::string>& options);
int run_linked_diff_cli(const ProjectSnapshot*, const std::map<std::string, std::string>& options);
int run_image_diff_cli(const ProjectSnapshot&, const std::map<std::string,std::string>& options);
int run_diff_cli(const ProjectSnapshot& snapshot, const std::map<std::string, std::string>& options);
int run_link_inputs_cli(const ProjectSnapshot&, const std::map<std::string, std::string>& options);
// Lists, reviews, adopts or withdraws replicated policies; publish saves (or previews) what an edit changes.
int run_replicated_cli(const ProjectSnapshot&, const std::map<std::string, std::string>& options,
                       const std::function<int(const ProjectChanges&, bool)>& publish);
}
