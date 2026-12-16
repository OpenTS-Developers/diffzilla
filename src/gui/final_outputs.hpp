#pragma once
#include <cstdint>
#include <filesystem>
#include <span>

namespace diffzilla::gui
{
// Files that a build run by diffzilla changed, recorded when the build process exits successfully. Such a file is
// complete, so a read of it does not wait for the stable-file check.
void mark_outputs_final(std::span<const std::filesystem::path> files);
// True while the file has the size and write time it had when the build exited, for up to a minute. A file written
// again after that, by any program, does not match and gets the stable-file check.
bool is_final_output(const std::filesystem::path&, std::filesystem::file_time_type written, std::uintmax_t size);
} // namespace diffzilla::gui
