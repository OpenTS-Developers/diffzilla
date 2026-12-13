#pragma once
#include "build_command.hpp"
#include "diffzilla/diff_settings.hpp"

namespace diffzilla::build
{
// Syntax only; names the refused character and its UTF-16 position.
void validate_simple_command_text(std::string_view);
// The line run as cmd.exe /d /s /c "<line>" in Run in, relative to the project folder.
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
// Helpers of the command code. Not diffzilla::detail, which this would hide.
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
