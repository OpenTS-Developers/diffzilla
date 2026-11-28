#pragma once
#include <filesystem>
#include <functional>
namespace diffzilla::build
{
// Check before resolving a folder. The predicate permits synthetic remote-drive tests.
void validate_simple_run_in(const std::filesystem::path &,
                            const std::function<bool(const std::filesystem::path &)> &remote_drive = {},
                            bool project_folder = false);
}
