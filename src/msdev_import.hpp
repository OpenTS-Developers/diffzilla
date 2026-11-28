#pragma once
#include "json.hpp"
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
namespace diffzilla::detail
{
struct MsdevImport {
    std::string project;
    // Every configuration the file declares, in order, and the one imported.
    std::vector<std::string> configurations;
    std::string configuration;
    // Set when the file's default configuration (CFG=) is not one it declares,
    // and the first declared configuration was imported instead.
    std::string configuration_note;
    // Standard compile database entries, one per C or C++ source the
    // configuration builds with the default compiler step, as MSDEV runs it.
    nlohmann::json compile_commands = nlohmann::json::array();
    // Sources that build in another way: excluded from the configuration, a
    // custom build step, or a resource; each with its reason.
    nlohmann::json skipped = nlohmann::json::array();
};
// A VC5/VC6 Developer Studio project (.dsp). The configuration is a full name
// such as "Game - Win32 Release", in any case; empty selects the file's
// default (CFG=), or the first declared one when that default is stale. The
// directory is the project's own, where MSDEV runs the compiler. Refusals throw
// std::runtime_error, naming the line: a line or option the importer does not
// understand, an unknown configuration, or a conditional on anything but CFG.
MsdevImport import_dsp(std::string_view text, std::string_view configuration, const std::filesystem::path& directory);
// The makefile that Developer Studio exports from a project (Project > Export
// Makefile), with the same result. Sources compile with their CPP_SWITCHES, or
// CPP_PROJ when they have none, and only those whose objects the
// configuration's LINK32_OBJS or LIB32_OBJS lists are imported.
MsdevImport import_exported_makefile(std::string_view text, std::string_view configuration,
                                     const std::filesystem::path& directory);
} // namespace diffzilla::detail
