#pragma once
#include "build_command.hpp"
#include "diffzilla/diff_settings.hpp"

namespace diffzilla::build
{
// Syntax only; names the refused character and its UTF-16 position.
void validate_simple_command_text(std::string_view);
CommandProposal simple_command_proposal(const DiffConfiguration&, std::filesystem::path project_root);
CommandProposal simple_command_proposal(std::string_view command, std::string_view run_in,
                                        std::filesystem::path project_root);
// The same, with these variables set over the inherited environment.
CommandProposal simple_command_proposal(std::string_view command, std::string_view run_in,
                                        std::filesystem::path project_root,
                                        std::vector<detail::ProcessEnvironmentVariable> variables);
struct SharedBuildUnit {
    std::string id;
    // Mapping defaults; per-unit diff settings take precedence. Paths are
    // relative to rebuilt_root and source_root respectively.
    std::string object_path, source_path;
    // What the mapping calls it, for {unit_name}. A name can change, so nothing identifies a unit by it.
    std::string name;
    std::optional<DiffUnitSettings> settings;
    std::string settings_key;
    bool settings_resolved=false;
};
struct ResolvedBuildUnit {
    std::string id;
    std::optional<std::filesystem::path> source, object;
};
// Worker-side path resolution only. No shared command definition is needed.
// A mapping export filename requires a rebuilt root; it is not an output location.
ResolvedBuildUnit resolve_build_unit(const DiffConfiguration&, std::filesystem::path project_root, SharedBuildUnit,
                                     std::stop_token = {});
// Pure identity of effective unit inputs. Display preferences and build templates
// do not participate; this is not an approval or a filesystem path check.
std::string unit_command_input_key(const DiffConfiguration&, SharedBuildUnit);
// Definition/input identity for stale-review detection, not execution authority.
// Pure data: unrelated preferences/masks and unused unit paths are excluded.
std::string shared_command_input_key(const DiffConfiguration&, std::string_view scope, SharedBuildUnit);
bool shared_command_requires_unit(const DiffBuildCommand&);
// Binary, platform-specific identity of resolved paths and expanded arguments.
// Pure data; exclude the program when review explicitly overrides it locally.
// Persist only in local settings, with binary-safe encoding.
std::string shared_command_path_key(const CommandProposal&, bool include_program);
// Resolve a selected proposal for local review. This may resolve filesystem
// paths, but never reads source/object contents, searches PATH, approves or runs.
// A bare program requires an explicitly supplied absolute local executable.
CommandProposal shared_command_proposal(const DiffConfiguration&, std::string_view scope,
                                        std::filesystem::path project_root, SharedBuildUnit,
                                        detail::ProcessEnvironment local_environment,
                                        std::optional<std::filesystem::path> local_executable = {},
                                        std::stop_token = {});
// Command line mode: the command with {object_id}, {object_name}, {source} and {object}
// replaced for the object, with the escapes and errors of shared commands. A value
// that cmd.exe reads as syntax is refused. Paths are resolved without reading the
// filesystem. Without an object, a command that uses one is refused.
std::string expand_simple_command(std::string_view command, const DiffConfiguration&,
                                  const std::filesystem::path& project_root, const SharedBuildUnit* unit);
// The first documented placeholder in the text, for a command that would pass it as text.
std::optional<std::string> placeholder_in(std::string_view);
// Helpers shared by the earlier and the new command code. Not diffzilla::detail, which this would hide.
namespace command_detail
{
// A command template split at its placeholders. {{ and }} become literal braces. A } with no { before
// it is a part of its own, which the caller refuses or leaves as text. A { with no } after it throws
// "Unterminated shared build placeholder".
struct TemplatePart {
    enum class Kind { Text, Placeholder, StrayClose } kind = Kind::Text;
    std::string text; // the literal text, or the placeholder's name without braces
};
std::vector<TemplatePart> template_parts(std::string_view);
// The object's own settings, or the mapping's settings for it when none were resolved.
std::optional<DiffUnitSettings> configured_build_unit_settings(const DiffConfiguration&, const SharedBuildUnit&);
// The object with its settings' object and source paths applied over the mapping's paths.
SharedBuildUnit effective_build_unit(const DiffConfiguration&, SharedBuildUnit);
} // namespace command_detail
} // namespace diffzilla::build
