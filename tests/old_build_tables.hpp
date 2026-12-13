#pragma once
// [build.all] and [build.unit] as earlier versions wrote them. diffzilla still reads these tables, to offer
// them as command lines, but no longer writes them; tests that need them write the text here.
#include "diffzilla/diff_settings.hpp"
#include <string>
#include <string_view>

namespace diffzilla::testing
{
inline std::string old_build_toml_string(std::string_view value)
{
    std::string out = "\"";
    for (const char c : value) {
        if (c == '"' || c == '\\')
            out += '\\';
        out += c;
    }
    return out + "\"";
}
inline std::string old_build_table(std::string_view scope, const DiffBuildCommand& command)
{
    std::string text = "\n[build." + std::string(scope) + "]\nprogram = " + old_build_toml_string(command.program) +
                       "\ndirectory = " + old_build_toml_string(command.directory) + "\narguments = [";
    for (std::size_t i = 0; i < command.arguments.size(); ++i)
        text += (i ? ", " : "") + old_build_toml_string(command.arguments[i]);
    return text + "]\n";
}
// Adds the table at the end of the file. The file must not have the table yet.
inline DiffConfiguration with_old_build_table(const DiffConfiguration& configuration, std::string_view scope,
                                              const DiffBuildCommand& command,
                                              DiffSettingsFile target = DiffSettingsFile::Shared)
{
    if (target == DiffSettingsFile::ThisMachine)
        return with_local_text(configuration, configuration.local_text() + old_build_table(scope, command));
    auto files = configuration.files();
    auto& text = files["diff.toml"];
    if (text.empty())
        text = "schema_version = 1\n";
    text += old_build_table(scope, command);
    return parse_diff_configuration(files, configuration.local_text());
}
} // namespace diffzilla::testing
