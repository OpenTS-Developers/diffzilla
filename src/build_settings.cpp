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
} // namespace diffzilla::build
