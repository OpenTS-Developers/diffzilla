#pragma once
#include "diffzilla/task.hpp"
#include <filesystem>
#include <string_view>

namespace diffzilla::build
{
// Pure Windows DOS path interpretation for the observed ACP1251 CL11/12
// adapter. Normalize dots before following links; never consult ambient cwd.
// No filesystem access, process launch, environment capture or approval.
bool legacy_msvc_drive_absolute(const std::filesystem::path&);
std::filesystem::path legacy_msvc_compiler_path(std::string_view bytes, const std::filesystem::path& compiler_cwd,
                                                unsigned codepage = 1251, std::stop_token = {});
} // namespace diffzilla::build
