#pragma once
#include "diffzilla/project.hpp"
#include <string_view>

namespace diffzilla
{
// Sets the compiler of the project ([toolchain] compiler). Refuses an unknown one, and a change that records of the
// project don't allow.
void set_project_compiler(Project&, std::string_view compiler);
} // namespace diffzilla
