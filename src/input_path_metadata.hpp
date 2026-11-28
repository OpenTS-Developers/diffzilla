#pragma once
#include "diffzilla/model.hpp"
#include <filesystem>
namespace diffzilla::detail
{
// Metadata-only absolute selection. std::filesystem::absolute may collapse
// parent components on Windows; leave their resolution to the input worker.
inline std::filesystem::path absolute_input_selection(const std::filesystem::path& input)
{
    if (input.empty() || input.native().size() > 65536 ||
        input.native().find(std::filesystem::path::value_type{}) != input.native().npos)
        throw ValidationError("Input path is empty, oversized or contains NUL");
    if (input.is_absolute())
        return input;
    if (input.has_root_name() || input.has_root_directory())
        throw ValidationError("Input path has an ambiguous relative root");
    return std::filesystem::current_path() / input;
}
} // namespace diffzilla::detail
