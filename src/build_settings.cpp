#include "simple_run_in.hpp"
#include "build_settings.hpp"
#include "compile_record_encoding.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/metadata.hpp"
#include "input_path.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <type_traits>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::build
{
void validate_simple_command_text(std::string_view text)
{
    if (text.empty())
        throw std::invalid_argument("Enter a Command before building.");
    std::size_t units = 0;
    for (std::size_t at = 0; at < text.size();)
    {
        const auto first = static_cast<unsigned char>(text[at++]);
        std::uint32_t c = first;
        unsigned following = 0;
        std::uint32_t minimum = 0;
        if (first >= 0xc2 && first <= 0xdf)
        {
            c = first & 31;
            following = 1;
            minimum = 0x80;
        }
        else if (first >= 0xe0 && first <= 0xef)
        {
            c = first & 15;
            following = 2;
            minimum = 0x800;
        }
        else if (first >= 0xf0 && first <= 0xf4)
        {
            c = first & 7;
            following = 3;
            minimum = 0x10000;
        }
        else if (first >= 0x80)
            throw std::invalid_argument("Command has invalid UTF-8 at position " + std::to_string(units + 1) +
                                        ".");
        for (unsigned n = 0; n < following; ++n)
        {
            if (at == text.size() || (static_cast<unsigned char>(text[at]) & 0xc0) != 0x80)
                throw std::invalid_argument("Command has invalid UTF-8 at position " +
                                            std::to_string(units + 1) + ".");
            c = (c << 6) | (static_cast<unsigned char>(text[at++]) & 63);
        }
        if (c < minimum || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
            throw std::invalid_argument("Command has invalid UTF-8 at position " + std::to_string(units + 1) +
                                        ".");
        // Unicode Cc, Cf, Zl, Zp, and whitespace other than an ordinary space.
        const bool invisible =
            c < 0x20 || (c >= 0x7f && c <= 0xa0) || c == 0xad || (c >= 0x600 && c <= 0x605) || c == 0x61c ||
            c == 0x6dd || c == 0x70f || (c >= 0x890 && c <= 0x891) || c == 0x8e2 || c == 0x1680 ||
            c == 0x180e || (c >= 0x2000 && c <= 0x200f) || (c >= 0x2028 && c <= 0x202f) || c == 0x205f ||
            (c >= 0x2060 && c <= 0x2064) || (c >= 0x2066 && c <= 0x206f) || c == 0x3000 || c == 0xfeff ||
            (c >= 0xfff9 && c <= 0xfffb) || c == 0x110bd || c == 0x110cd || (c >= 0x13430 && c <= 0x1343f) ||
            (c >= 0x1bca0 && c <= 0x1bca3) || (c >= 0x1d173 && c <= 0x1d17a) || c == 0xe0001 ||
            (c >= 0xe0020 && c <= 0xe007f);
        if (invisible)
        {
            std::ostringstream message;
            message << "Command contains U+" << std::uppercase << std::hex << std::setfill('0')
                    << std::setw(4) << c << std::dec << " at position " << units + 1
                    << ". Remove it before building.";
            throw std::invalid_argument(message.str());
        }
        units += c > 0xffff ? 2 : 1;
        if (units > 8000)
            throw std::invalid_argument("Command is longer than 8,000 UTF-16 units.");
    }
}
namespace
{
namespace fs = std::filesystem;
void need(bool condition, const char* message)
{
    if (!condition)
        throw std::invalid_argument(message);
}
fs::path path(std::string_view value)
{
    validate_metadata_text(value);
    need(value.find('\0') == value.npos, "NUL in shared build path");
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
std::string utf8(const fs::path& value)
{
    const auto bytes = value.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
void relative(std::string_view value)
{
    need(!value.empty() && value.size() <= 4096 && value.front() != '/' && value.find('\\') == value.npos,
         "Use relative paths with forward slashes within the length limit for shared build settings");
    for (std::size_t at = 0; at < value.size();) {
        auto end = value.find('/', at);
        if (end == value.npos)
            end = value.size();
        const auto component = value.substr(at, end - at);
        need(!component.empty() && end != value.size() - 1, "Empty shared build path component");
        if (component != "." && component != "..")
            need(detail::portable_path_error(component).empty(), "Invalid shared build path component");
        at = end + 1;
    }
}
fs::path resolved_setting(const fs::path& root, std::string_view value, std::stop_token stop = {})
{
    try {
        return detail::ordered_input_path(resolve_settings_path(root, value), stop);
    } catch (const ValidationError& error) {
        throw std::invalid_argument(error.what());
    }
}
fs::path lexical_setting(const fs::path& root, std::string_view value)
{
    try {
        return resolve_settings_path(root, value).lexically_normal();
    } catch (const ValidationError& error) {
        throw std::invalid_argument(error.what());
    }
}
// cmd.exe reads these as syntax even inside a word, so a value must not bring them in.
void refuse_cmd_syntax(std::string_view key, std::string_view value)
{
    for (const unsigned char c : value) {
        if (c >= 32 && c != 127 && std::string_view("\"%!^&|<>()").find(static_cast<char>(c)) == std::string_view::npos)
            continue;
        const std::string shown = c < 32 || c == 127 ? "a control character" : std::string("'") + static_cast<char>(c) + "'";
        throw std::invalid_argument("{" + std::string(key) + "} is \"" + std::string(value.substr(0, 256)) +
                                    "\", which contains " + shown +
                                    ". cmd.exe reads it as part of the command, so Command line builds refuse it. "
                                    "Use a Project command for this object.");
    }
}
std::string expand(std::string_view value, const SharedBuildUnit& unit, const fs::path& source_root,
                   const fs::path& rebuilt_root, bool command_line = false)
{
    const auto path_value = [&](const fs::path& root, std::string_view setting) {
        return utf8(command_line ? lexical_setting(root, setting) : resolved_setting(root, setting));
    };
    const auto add = [&](std::string_view key, const std::string& text) {
        if (command_line)
            refuse_cmd_syntax(key, text);
        return text;
    };
    std::string result;
    for (const auto& part : command_detail::template_parts(value)) {
        need(part.kind != command_detail::TemplatePart::Kind::StrayClose, "Unescaped shared build brace");
        if (part.kind == command_detail::TemplatePart::Kind::Text)
            result += part.text;
        else {
            const std::string_view key = part.text;
            if ((key == "unit" || key == "object_id")) {
                need(!unit.id.empty(), "Choose an object to use its object ID.");
                result += add(key, unit.id);
            } else if ((key == "unit_name" || key == "object_name")) {
                need(!unit.name.empty(), "Choose a named object to use its name.");
                result += add(key, unit.name);
            } else if (key == "object") {
                need(!unit.object_path.empty(), "Set a rebuilt object path for {object}");
                result += add(key, path_value(rebuilt_root, unit.object_path));
            } else if (key == "source") {
                need(!unit.source_path.empty(), "Set a source path for {source}");
                result += add(key, path_value(source_root, unit.source_path));
            } else if (command_line)
                throw std::invalid_argument("The command has an unknown placeholder {" + std::string(key) +
                                            "}. Write {{ and }} for a literal brace.");
            else
                need(false, "Unknown shared build placeholder");
        }
        need(result.size() <= 64 * 1024, "Expanded build argument exceeds 64 KiB");
    }
    return result;
}
struct TemplateInputs {
    bool id = false, source = false, object = false, name = false;
    std::string first;
};
void scan_template(std::string_view argument, TemplateInputs& result)
{
    for (const auto& part : command_detail::template_parts(argument)) {
        if (part.kind != command_detail::TemplatePart::Kind::Placeholder)
            continue;
        const std::string_view key = part.text;
        const bool known = key == "unit" || key == "object_id" || key == "unit_name" || key == "object_name" ||
                           key == "source" || key == "object";
        if (known && result.first.empty())
            result.first = "{" + std::string(key) + "}";
        if ((key == "unit" || key == "object_id"))
            result.id = true;
        else if ((key == "unit_name" || key == "object_name"))
            result.id = result.name = true;
        else if (key == "source")
            result.source = true;
        else if (key == "object")
            result.object = true;
    }
}
TemplateInputs template_inputs(const DiffBuildCommand& command)
{
    TemplateInputs result;
    for (const auto& argument : command.arguments)
        scan_template(argument, result);
    return result;
}
fs::path resolved_mapping(const fs::path& root, std::string_view value, std::stop_token stop = {})
{
    if (!value.empty()) relative(value);
    return resolved_setting(root, value, stop);
}
std::optional<DiffUnitSettings> configured_unit_settings(const DiffConfiguration& configuration,const SharedBuildUnit& unit) {
    // The panel passes the settings it resolved for the open object; other callers look them up.
    return unit.settings_resolved?unit.settings:settings_for_object(configuration,unit.id,unit.object_path);
}
SharedBuildUnit effective_unit(const DiffConfiguration& configuration, SharedBuildUnit unit)
{
    const auto configured = configured_unit_settings(configuration,unit);
    if (!unit.object_path.empty() && (!configured || configured->object_path.empty()))
        relative(unit.object_path);
    if (!unit.source_path.empty() && (!configured || configured->source_path.empty()))
        relative(unit.source_path);
    if (const auto entry = configured_unit_settings(configuration,unit); entry.has_value()) {
        if (!entry->object_path.empty())
            unit.object_path = entry->object_path;
        if (!entry->source_path.empty())
            unit.source_path = entry->source_path;
    }
    return unit;
}
} // namespace
std::vector<command_detail::TemplatePart> command_detail::template_parts(std::string_view value)
{
    std::vector<TemplatePart> parts;
    const auto text = [&](std::string_view piece) {
        if (parts.empty() || parts.back().kind != TemplatePart::Kind::Text)
            parts.push_back({TemplatePart::Kind::Text, {}});
        parts.back().text += piece;
    };
    for (std::size_t i = 0; i < value.size();) {
        if ((value[i] == '{' || value[i] == '}') && i + 1 < value.size() && value[i + 1] == value[i]) {
            text(value.substr(i, 1));
            i += 2;
        } else if (value[i] == '{') {
            const auto end = value.find('}', i + 1);
            need(end != value.npos, "Unterminated shared build placeholder");
            parts.push_back({TemplatePart::Kind::Placeholder, std::string(value.substr(i + 1, end - i - 1))});
            i = end + 1;
        } else if (value[i] == '}') {
            parts.push_back({TemplatePart::Kind::StrayClose, "}"});
            ++i;
        } else {
            const auto next = value.find_first_of("{}", i);
            const auto end = next == value.npos ? value.size() : next;
            text(value.substr(i, end - i));
            i = end;
        }
    }
    return parts;
}
std::optional<DiffUnitSettings> command_detail::configured_build_unit_settings(const DiffConfiguration& configuration,
                                                                       const SharedBuildUnit& unit)
{
    return configured_unit_settings(configuration, unit);
}
SharedBuildUnit command_detail::effective_build_unit(const DiffConfiguration& configuration, SharedBuildUnit unit)
{
    return effective_unit(configuration, std::move(unit));
}
std::string unit_command_input_key(const DiffConfiguration& configuration, SharedBuildUnit unit)
{
    validate_metadata_text(unit.id);
    need(!unit.id.empty() && unit.id.size() <= 4096 &&
             std::ranges::none_of(unit.id, [](unsigned char c) { return c < 32 || c == 127; }),
         "Select a valid comparison unit before reviewing a unit command");
    const auto configured = configured_unit_settings(configuration,unit);
    const bool explicit_object = configured.has_value() && !configured->object_path.empty();
    unit = effective_unit(configuration, std::move(unit));
    record_detail::Writer writer("unit-command-inputs/v1", 65536, {});
    writer.blob(unit.id);
    writer.blob(unit.source_path);
    writer.blob(unit.source_path.empty() ? std::string_view{} : configuration.source_root());
    writer.blob(unit.object_path);
    writer.blob(unit.object_path.empty() ? std::string_view{} : configuration.rebuilt_root());
    writer.integer(explicit_object || !configuration.rebuilt_root().empty());
    detail::Sha256 hash;
    hash.update(writer.finish());
    return hash.finish();
}
ResolvedBuildUnit resolve_build_unit(const DiffConfiguration& configuration, fs::path project_root,
                                     SharedBuildUnit unit, std::stop_token stop)
{
    need(project_root.is_absolute(), "Build-unit resolution requires an absolute project root");
    validate_metadata_text(unit.id);
    need(!unit.id.empty() && unit.id.size() <= 4096 &&
             std::ranges::none_of(unit.id, [](unsigned char c) { return c < 32 || c == 127; }),
         "Select a valid comparison unit before matching compile records");
    const auto configured = configured_unit_settings(configuration,unit);
    const bool explicit_object = configured.has_value() && !configured->object_path.empty();
    unit = effective_unit(configuration, std::move(unit));
    project_root = detail::ordered_input_path(project_root, stop);
    ResolvedBuildUnit result;
    result.id = unit.id;
    const bool explicit_source = configured.has_value() && !configured->source_path.empty();
    if (!unit.source_path.empty())
        result.source = (explicit_source ? resolved_setting : resolved_mapping)(resolved_setting(project_root, configuration.source_root(), stop), unit.source_path, stop);
    if (!unit.object_path.empty() && (explicit_object || !configuration.rebuilt_root().empty()))
        result.object = (explicit_object ? resolved_setting : resolved_mapping)(resolved_setting(project_root, configuration.rebuilt_root(), stop), unit.object_path, stop);
    return result;
}
bool shared_command_requires_unit(const DiffBuildCommand& command)
{
    validate_diff_build_command(command);
    const auto used = template_inputs(command);
    return used.id || used.source || used.object;
}
std::string shared_command_input_key(const DiffConfiguration& configuration, std::string_view scope,
                                     SharedBuildUnit unit)
{
    need(scope == "all" || scope == "unit", "Unknown shared build command scope");
    const auto found = configuration.build_commands().find(std::string(scope));
    need(found != configuration.build_commands().end(), "Shared build command was removed");
    const auto& command = found->second;
    unit = effective_unit(configuration, std::move(unit));
    validate_metadata_text(unit.id);
    need(unit.id.size() <= 4096, "Shared unit identity exceeds 4 KiB");
    const auto used = template_inputs(command);
    std::string result = "shared-build-inputs-v1:";
    const auto field = [&](std::string_view value) {
        result += std::to_string(value.size());
        result += ':';
        result += value;
    };
    field(scope);
    field(command.program);
    field(command.directory);
    field(configuration.source_root());
    field(std::to_string(command.arguments.size()));
    for (const auto& argument : command.arguments)
        field(argument);
    if (scope == "unit" || used.id || used.source || used.object)
        field(unit.id);
    if (used.name) {
        validate_metadata_text(unit.name);
        field(unit.name);
    }
    if (used.source)
        field(unit.source_path);
    if (used.object) {
        field(configuration.rebuilt_root());
        field(unit.object_path);
    }
    return result;
}
std::string shared_command_path_key(const CommandProposal& proposal, bool include_program)
{
#ifdef _WIN32
    std::string result = "shared-build-paths/windows/v1";
#else
    std::string result = "shared-build-paths/posix/v1";
#endif
    const auto number = [&](std::uint64_t value) {
        for (unsigned i = 0; i < 8; ++i)
            result.push_back(static_cast<char>((value >> (8 * i)) & 255));
    };
    const auto field = [&](const std::filesystem::path& path) {
        const auto& raw = path.native();
        number(raw.size());
        using U = std::make_unsigned_t<std::filesystem::path::value_type>;
        for (const auto c : raw)
            for (unsigned i = 0; i < sizeof(U); ++i)
                result.push_back(static_cast<char>((static_cast<U>(c) >> (8 * i)) & 255));
    };
    const auto& spec = proposal.specification();
    const auto& command = spec.process;
    number(include_program);
    field(spec.project_root);
    field(*command.working_directory);
    if (include_program)
        field(command.executable);
    number(command.arguments.size());
    for (const auto& argument : command.arguments)
        field(argument);
    return result;
}
CommandProposal shared_command_proposal(const DiffConfiguration& configuration, std::string_view scope,
                                        fs::path project_root, SharedBuildUnit unit,
                                        detail::ProcessEnvironment environment,
                                        std::optional<fs::path> local_executable, std::stop_token stop)
{
    if (stop.stop_requested())
        throw TaskCancelled{};
    need(scope == "all" || scope == "unit", "Unknown shared build command scope");
    const auto found = configuration.build_commands().find(std::string(scope));
    need(found != configuration.build_commands().end(), "No shared build command for this scope");
    need(project_root.is_absolute(), "Shared build requires an absolute project root");
    validate_metadata_text(unit.id);
    need(unit.id.size() <= 4096 && std::ranges::none_of(unit.id, [](unsigned char c) { return c < 32 || c == 127; }),
         "Invalid shared build unit identity");
    if (scope == "unit")
        need(!unit.id.empty(), "Select a comparison unit before building one unit");
    const auto& command = found->second;
    const auto used = template_inputs(command);
    const auto configured_unit = configured_unit_settings(configuration,unit);
    if (used.object)
        need(!configuration.rebuilt_root().empty() ||
                 (configured_unit.has_value() && !configured_unit->object_path.empty()),
             "Set the objects folder or the path to this object before using {object}");
    unit = effective_unit(configuration, std::move(unit));
    project_root = detail::ordered_input_path(project_root, stop);
    const auto source_root = resolved_setting(project_root, configuration.source_root());
    const auto rebuilt_root = resolved_setting(project_root, configuration.rebuilt_root());
    CommandSpecification result;
    result.project_root = project_root;
    auto& process = result.process;
    if (local_executable) {
        need(local_executable->is_absolute(), "Choose an absolute local executable");
        process.executable = detail::ordered_input_path(*local_executable, stop);
    } else {
        const auto program = path(command.program);
        need(program.has_parent_path(), "Resolve the shared program to an absolute executable on this machine");
        process.executable = resolved_setting(source_root, command.program);
    }
    process.working_directory = resolved_setting(source_root, command.directory);
    process.environment = std::move(environment);
    process.output_policy = detail::ProcessOutputPolicy::RetainTail;
    for (const auto& argument : command.arguments) {
        if (stop.stop_requested())
            throw TaskCancelled{};
        process.arguments.push_back(path(expand(argument, unit, source_root, rebuilt_root)));
    }
    return propose_command(std::move(result), stop);
}
void validate_simple_run_in(const std::filesystem::path &folder,
                            const std::function<bool(const std::filesystem::path &)> &remote_drive,
                            bool project_folder)
{
    const auto *message = project_folder
        ? "The project folder is on a network drive. Set Run in to a local folder."
        : "Network folders are not supported for Run in.";
#ifdef _WIN32
    const auto &value = folder.native();
    const bool unc = value.starts_with(L"\\\\") || value.starts_with(L"//");
    need(!unc, message);
    const bool remote = remote_drive ? remote_drive(folder)
                                    : GetDriveTypeW(folder.root_path().c_str()) == DRIVE_REMOTE;
#else
    need(!folder.generic_string().starts_with("//"), message);
    const bool remote = remote_drive && remote_drive(folder);
#endif
    need(!remote, message);
}
CommandProposal simple_command_proposal(std::string_view command, std::string_view run_in,
                                        std::filesystem::path root)
{
    return simple_command_proposal(command, run_in, std::move(root), {});
}
CommandProposal simple_command_proposal(std::string_view command, std::string_view run_in,
                                        std::filesystem::path root,
                                        std::vector<detail::ProcessEnvironmentVariable> variables)
{
    validate_simple_command_text(command);
#ifdef _WIN32
    std::wstring system(32768, L'\0');
    const auto length = GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size()));
    need(length && length < system.size(), "Cannot find the system cmd.exe.");
    system.resize(length);
    CommandSpecification spec;
    spec.project_root = std::move(root);
    auto &process = spec.process;
    process.executable = std::filesystem::path(system) / L"cmd.exe";
    process.command_line =
        L"\"" + process.executable.native() + L"\" /d /s /c \"" + path(command).native() + L"\"";
    validate_simple_run_in(resolve_settings_path(spec.project_root, run_in.empty() ? "." : run_in), {}, run_in.empty());
    process.working_directory = resolved_setting(spec.project_root, run_in.empty() ? "." : run_in);
    validate_simple_run_in(*process.working_directory, {}, run_in.empty());
    process.environment.inherit = true;
    process.environment.variables = std::move(variables);
    process.output_policy = detail::ProcessOutputPolicy::RetainTail;
    return propose_command(std::move(spec));
#else
    (void)run_in;
    (void)root;
    (void)variables;
    throw std::invalid_argument("Command line builds require Windows.");
#endif
}
std::string expand_simple_command(std::string_view command, const DiffConfiguration& configuration,
                                  const std::filesystem::path& project_root, const SharedBuildUnit* selected)
{
    if (command.find_first_of("{}") == command.npos)
        return std::string(command);
    TemplateInputs used;
    try {
        scan_template(command, used);
    } catch (const std::invalid_argument&) {
        throw std::invalid_argument("The command has a { without a closing }. Write {{ and }} for a literal brace.");
    }
    SharedBuildUnit unit;
    if (used.id || used.source || used.object) {
        if (!selected)
            throw std::invalid_argument("No object is open, and the command uses " + used.first +
                                        ". Open an object, or choose one with Choose object\u2026 under Advanced.");
        unit = *selected;
        const auto configured = configured_unit_settings(configuration, unit);
        if (used.object)
            need(!configuration.rebuilt_root().empty() || (configured.has_value() && !configured->object_path.empty()),
                 "Set the objects folder or the path to this object before using {object}");
        unit = effective_unit(configuration, std::move(unit));
    }
    const auto source_root = lexical_setting(project_root, configuration.source_root());
    const auto rebuilt_root = lexical_setting(project_root, configuration.rebuilt_root());
    try {
        return expand(command, unit, source_root, rebuilt_root, true);
    } catch (const std::invalid_argument& error) {
        if (std::string_view(error.what()) == "Unescaped shared build brace")
            throw std::invalid_argument("The command has a } without an opening {. Write {{ and }} for a literal brace.");
        throw;
    }
}
std::optional<std::string> placeholder_in(std::string_view text)
{
    for (const auto* token : {"{object_id}", "{unit}", "{object_name}", "{unit_name}", "{source}", "{object}"})
        if (text.find(token) != text.npos)
            return std::string(token);
    return std::nullopt;
}
CommandProposal simple_command_proposal(const DiffConfiguration &configuration, std::filesystem::path root)
{
    return simple_command_proposal(configuration.command(), configuration.run_in(), std::move(root));
}
} // namespace diffzilla::build
