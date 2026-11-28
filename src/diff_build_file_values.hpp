#pragma once
#include "diffzilla/diff_settings.hpp"
#include <vector>
namespace diffzilla::detail
{
// Raw and parsed spellings from both layers, including a masked value.
struct BuildFileValue
{
    std::string text;
    DiffSettingsFile file;
};
std::vector<BuildFileValue> diff_build_file_values(const DiffConfiguration &, std::string_view key);
} // namespace diffzilla::detail
