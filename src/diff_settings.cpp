#include "diffzilla/diff_settings.hpp"
#include "diff_build_file_values.hpp"
#include "diff_setting_presence.hpp"
#include "diff_scoring_settings.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/metadata.hpp"
#include "portable_path.hpp"
#include "toml.hpp"
#include "diff_settings_hand.hpp"
#include "diff_settings_text.hpp"
#include "project_transaction.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <functional>
#include <set>
#include <sstream>

namespace diffzilla {
struct DiffConfigurationData {
    DiffConfiguration::Files files;
    std::string source_root, rebuilt_root, original;
    std::vector<DiffSettingsProblem> problems, local_source_problems, library_sources;
    std::vector<std::string> library_paths;
    std::string comparison_digest;
    std::string local_text, local_problem, problem, digest, command, run_in, object_command;
    std::optional<int> timeout_minutes;
    std::optional<DiffBuildEnvironment> build_environment;
    std::string local_layer_problem, local_read_problem;
    std::shared_ptr<const toml::table> local_values;
    bool local_build_problem = false;
    std::map<std::string, DiffSettingsFile> origins;
    std::map<StableId, DiffUnitSettings> units;
    DiffPreferences preferences;
    DiffLinkedSettings linked;
    std::map<std::string, DiffBuildCommand> build_commands;
    std::vector<DiffPair> pairs;
    std::vector<DiffIgnore> ignored;
    std::vector<DiffOwn> own;
    std::vector<DiffMask> masks;
    DiffMaskPolicy mask_policy;
    DiffMaskRules mask_rules;
    std::size_t retained = 0;
};
namespace {
void need(bool condition, std::string message)
{
    if (!condition) throw ValidationError("Diff settings: " + std::move(message));
}
std::string family(std::string_view path)
{
    if (path == "diff.toml") return "configuration";
    for (const auto stem : {std::string_view("pairs"), std::string_view("ignored"), std::string_view("masks"), std::string_view("own")}) {
        const auto prefix = std::string("diff/") + std::string(stem);
        if (path == prefix + ".csv") return std::string(stem);
        if (!path.starts_with(prefix + "-") || !path.ends_with(".csv")) continue;
        const auto digits = path.substr(prefix.size() + 1, path.size() - prefix.size() - 5);
        std::uint32_t number = 0;
        const auto result = std::from_chars(digits.data(), digits.data() + digits.size(), number);
        if (!digits.empty() && digits.front() != '0' && result.ec == std::errc{} && result.ptr == digits.data() + digits.size() && number)
            return std::string(stem);
    }
    return {};
}
void closed(const toml::table& table, std::initializer_list<std::string_view> allowed)
{
    for (const auto& [key, node] : table) {
        (void)node;
        bool known = false;
        for (const auto name : allowed) if (key.str() == name) known = true;
        need(known, "unknown field " + std::string(key.str()));
    }
}
std::string text(const toml::node& node, std::size_t maximum = 4096)
{
    auto value = node.value<std::string>();
    need(value.has_value() && !value->empty() && value->size() <= maximum, "expected nonempty string within limits");
    for (unsigned char c : *value) need(c >= 32 && c != 127, "control character in string");
    return *value;
}
void shared_path_for_write(std::string_view value, std::string_view key)
{
    try {
        const auto path = settings_path(value, DiffSettingsFile::Shared);
        need(path.front() != '/' && !(path.size() >= 2 && path[1] == ':'),
             "write a relative path here, or save the full path on This machine (.local/diff.toml)");
    } catch (const ValidationError& error) {
        throw ValidationError("diff.toml: " + std::string(key) + ": " + error.what());
    }
}
std::string local_path_for_write(std::string_view value, std::string_view key)
{
    try { return settings_path(value, DiffSettingsFile::ThisMachine); }
    catch (const ValidationError& error) {
        throw ValidationError(".local/diff.toml: " + std::string(key) + ": " + error.what());
    }
}
// diff.toml is one file holding a row per unit, so it grows with the project; the writer splits the CSV parts.
void raw_limits(std::string_view value, bool split)
{
    need(!split || value.size() <= 512 * 1024, "file exceeds 512 KiB");
    need(value.find('\0') == value.npos, "file contains NUL");
    std::size_t begin = 0;
    for (std::size_t i = 0; i <= value.size(); ++i) if (i == value.size() || value[i] == '\n') {
        need(i - begin <= 4096, "line exceeds 4 KiB");
        validate_metadata_text(value.substr(begin, i - begin));
        begin = i + 1;
    }
}

} // namespace
std::string settings_path(std::string_view value, DiffSettingsFile file)
{
    need(!value.empty() && value.size() <= 4096, "write a nonempty path of at most 4096 bytes");
    validate_metadata_text(value);
    // Decode validated UTF-8 to reject controls and invisible Unicode format characters.
    for (std::size_t i = 0; i < value.size();) {
        const auto lead = static_cast<unsigned char>(value[i++]);
        const unsigned length = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
        std::uint32_t c = lead & (length == 1 ? 0x7f : length == 2 ? 0x1f : length == 3 ? 0xf : 7);
        for (unsigned n = 1; n < length; ++n) c = (c << 6) | (static_cast<unsigned char>(value[i++]) & 63);
        const bool format = c == 0xad || c == 0x61c || c == 0x6dd || c == 0x70f || c == 0x8e2 ||
            (c >= 0x600 && c <= 0x605) || (c >= 0x890 && c <= 0x891) || c == 0x180e ||
            (c >= 0x200b && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) ||
            (c >= 0x2060 && c <= 0x2064) || (c >= 0x2066 && c <= 0x206f) || c == 0xfeff ||
            (c >= 0xfff9 && c <= 0xfffb) || c == 0x110bd || c == 0x110cd ||
            (c >= 0x13430 && c <= 0x1343f) || (c >= 0x1bca0 && c <= 0x1bca3) ||
            (c >= 0x1d173 && c <= 0x1d17a) || c == 0xe0001 || (c >= 0xe0020 && c <= 0xe007f);
        need(c >= 32 && !(c >= 127 && c <= 159) && !format && c != 0x2028 && c != 0x2029,
             "write a path without control or invisible characters");
    }
    std::string result(value);
    std::replace(result.begin(), result.end(), '\\', '/');
    need(!result.starts_with("//./") && !result.starts_with("//?/") && !result.starts_with("/??/"),
         "device paths are refused; write a regular file or folder path");
    const bool drive = result.size() >= 2 && ((result[0] >= 'A' && result[0] <= 'Z') ||
        (result[0] >= 'a' && result[0] <= 'z')) && result[1] == ':';
    need(!drive || (result.size() >= 3 && result[2] == '/'),
         "drive-relative paths are refused; write a full path such as D:/folder");
    const bool network = result.starts_with("//");
    need(!network || file == DiffSettingsFile::ThisMachine,
         "network paths are refused in Shared; write the path in This machine (.local/diff.toml)");
    std::size_t begin = drive ? 3 : network ? 2 : result.front() == '/' ? 1 : 0;
    unsigned parts = 0;
    while (begin < result.size()) {
        auto end = result.find('/', begin);
        if (end == result.npos) end = result.size();
        const auto part = std::string_view(result).substr(begin, end - begin);
        need(!part.empty(), "doubled separators are refused; write one slash between path parts");
        if (network && parts < 2)
            need(part != "." && part != "..", "write a network path with a server and share");
        if (part != "." && part != "..")
            need(detail::portable_path_error(part).empty(), "device names or invalid path parts are refused; write a regular file or folder name");
        auto stem = std::string(part.substr(0, part.find('.')));
        std::ranges::transform(stem, stem.begin(), [](unsigned char c) { return c >= 'a' && c <= 'z' ? char(c - 'a' + 'A') : char(c); });
        while (!stem.empty() && stem.back() == ' ') stem.pop_back();
        const bool device = stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
            stem == "CONIN$" || stem == "CONOUT$" ||
            ((stem.starts_with("COM") || stem.starts_with("LPT")) &&
                ((stem.size() == 4 && stem[3] >= '0' && stem[3] <= '9') ||
                stem.substr(3) == "\xc2\xb9" || stem.substr(3) == "\xc2\xb2" || stem.substr(3) == "\xc2\xb3"));
        need(!device, "device names are refused; write a regular file or folder name");
        ++parts;
        begin = end + 1;
    }
    need(!network || parts >= 2, "write a network path with a server and share");
    // A single final separator is accepted. Roots retain it.
    if (result.size() > 1 && result.back() == '/' && !(drive && result.size() == 3) && !(network && parts == 2))
        result.pop_back();
    return result;
}

std::filesystem::path resolve_settings_path(const std::filesystem::path& base, std::string_view value)
{
    if (value.empty()) return base;
    const auto normalized = settings_path(value, DiffSettingsFile::ThisMachine);
    const auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(normalized.data()), normalized.size()));
#ifdef _WIN32
    need(normalized.front() != '/' || normalized.starts_with("//"),
         "a path without a drive is ambiguous on Windows; write a full path such as D:/folder or a relative path");
#endif
    return path.is_absolute() ? path : base / path;
}
namespace {
void atom(std::string_view value)
{
    need(!value.empty() && value.size() <= 4096, "empty or oversized decision field");
    for (unsigned char c : value) need(c >= 32 && c != 127, "control character in decision field");
}
}

bool is_diff_configuration_path(std::string_view path) noexcept
{
    // No allocations on traversal admission paths.
    if (path == "diff.toml" || path == "diff/pairs.csv" || path == "diff/ignored.csv" || path == "diff/masks.csv" || path == "diff/own.csv") return true;
    for (const auto prefix : {std::string_view("diff/pairs-"), std::string_view("diff/ignored-"), std::string_view("diff/masks-"), std::string_view("diff/own-")}) {
        if (!path.starts_with(prefix) || !path.ends_with(".csv")) continue;
        auto digits = path.substr(prefix.size(), path.size() - prefix.size() - 4);
        if (digits.empty() || digits.front() == '0') continue;
        std::uint32_t value = 0;
        auto result = std::from_chars(digits.data(), digits.data() + digits.size(), value);
        if (result.ec == std::errc{} && result.ptr == digits.data() + digits.size() && value) return true;
    }
    return false;
}

namespace {
std::string normalized_settings(std::string_view bytes)
{
    if (bytes.starts_with("\xef\xbb\xbf")) bytes.remove_prefix(3);
    std::string normalized;
    normalized.reserve(bytes.size());
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] == '\r' && i + 1 < bytes.size() && bytes[i + 1] == '\n') continue;
        normalized += bytes[i];
    }
    return normalized;
}
std::string settings_style(std::string text, std::string_view original)
{
    text = detail::wrap_setting_commands(detail::keep_setting_spelling(normalized_settings(text), normalized_settings(original)));
    if (original.find("\r\n") != original.npos) {
        std::string crlf;
        for (char c : text) { if (c == '\n') crlf += '\r'; crlf += c; }
        text = std::move(crlf);
    }
    if (original.starts_with("\xef\xbb\xbf")) text.insert(0, "\xef\xbb\xbf");
    return text;
}

using detail::canonical_settings;
using detail::settings_for_edit;
using detail::preserve_settings;
DiffConfiguration::Files styled_files(DiffConfiguration::Files files, const DiffConfiguration& original)
{
    const auto before = original.files().find("diff.toml");
    const auto after = files.find("diff.toml");
    if (after != files.end()) {
        if (before == original.files().end()) after->second = settings_style(after->second, {});
        else if (before->second != after->second) after->second = preserve_settings(before->second, settings_style(after->second, before->second));
    }
    return files;
}
std::string formatted(const toml::table& table)
{
    std::ostringstream out; out.exceptions(std::ios::badbit | std::ios::failbit); out << table << '\n';
    return out.str();
}

void prune_empty_settings(toml::table& table)
{
    std::vector<std::string> empty;
    for (auto& [key, value] : table) {
        if (!value.is_table()) continue;
        prune_empty_settings(*value.as_table());
        if (value.as_table()->empty()) empty.emplace_back(key.str());
    }
    for (const auto& key : empty) table.erase(key);
}
toml::table local_table_for_edit(std::string_view bytes)
{
    if (bytes.empty()) return {};
    const auto normalized = normalized_settings(bytes);
    try {
        raw_limits(normalized, false);
        auto table = toml::parse(normalized); canonical_settings(table); return table;
    } catch (const toml::parse_error& error) {
        throw ValidationError(".local/diff.toml line " + std::to_string(error.source().begin.line) + ": malformed TOML");
    } catch (const ValidationError& error) {
        throw ValidationError(".local/diff.toml line 1: " + std::string(error.what()));
    }
}
std::string local_replacement(std::string_view bytes)
{
    if (bytes.empty()) return {};
    auto table = local_table_for_edit(bytes);
    prune_empty_settings(table);
    if ((table.empty() || (table.size() == 1 && table.contains("schema_version"))) && bytes.find('#') == bytes.npos) return {};
    return std::string(bytes);
}
DiffConfiguration shared_settings_layer(const DiffConfiguration& configuration)
{
    const auto found = configuration.files().find("diff.toml");
    return parse_diff_configuration(found == configuration.files().end() ? DiffConfiguration::Files{}
        : DiffConfiguration::Files{{"diff.toml", found->second}});
}
DiffConfiguration replace_shared_settings(const DiffConfiguration& configuration, const DiffConfiguration& replacement)
{
    auto files = configuration.files();
    const auto found = replacement.files().find("diff.toml");
    if (found == replacement.files().end()) files.erase("diff.toml");
    else files["diff.toml"] = found->second;
    return parse_diff_configuration(files, configuration.local_text(), nullptr, &configuration, true);
}
template<class T>
T shared_edit_value(const DiffConfiguration& configuration, std::string_view key,
                    const T& value, const T& effective, const T& shared)
{
    if (configuration.origin(key) != DiffSettingsFile::ThisMachine) return value;
    need(value == effective, std::string(key) + " is set in This machine. Change it in .local/diff.toml or remove it there before editing Shared.");
    return shared;
}
template<class Edit>
DiffConfiguration edit_local_table(const DiffConfiguration& configuration, Edit edit)
{
    auto table = local_table_for_edit(configuration.local_text());
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    edit(table);
    return parse_diff_configuration(configuration.files(),
        local_replacement(preserve_settings(configuration.local_text(), settings_style(formatted(table), configuration.local_text()))), nullptr, &configuration, true);
}
constexpr std::array<std::string_view, 3> build_group_keys{"run_in", "command", "object_command"};
bool local_build_group(const toml::table& build) { return build.contains("command") || build.contains("object_command"); }
void strip_unit_build_commands(toml::table& table)
{
    for (const auto name : {"units", "objects"})
        if (auto* entries = table[name].as_table())
            for (auto& [key, value] : *entries) {
                (void)key;
                if (auto* entry = value.as_table()) entry->erase("build_command");
            }
}
// A settings file that cannot be read offers no build command at all.
void clear_build_settings(DiffConfigurationData& data)
{
    data.build_commands.clear(); data.command.clear(); data.run_in.clear(); data.object_command.clear();
    data.timeout_minutes.reset(); data.build_environment.reset();
    for (auto& [id, unit] : data.units) { (void)id; unit.build_command.clear(); }
}
void merge_settings(toml::table& shared, const toml::table& local, std::string prefix = {})
{
    for (const auto& [key, value] : local) {
        const auto name = prefix + std::string(key.str());
        if (value.is_table() && shared[key].is_table() && name != "build.all" && name != "build.unit")
            merge_settings(*shared[key].as_table(), *value.as_table(), name + ".");
        else shared.insert_or_assign(key, value);
    }
}
void setting_origins(const toml::table& table, std::map<std::string, DiffSettingsFile>& origins,
                     DiffSettingsFile file, std::string prefix = {})
{
    for (const auto& [key, value] : table) {
        auto name = prefix + std::string(key.str());
        origins[name] = file;
        if (value.is_table()) setting_origins(*value.as_table(), origins, file, name + ".");
    }
}
} // namespace

DiffConfiguration parse_diff_configuration_core(const DiffConfiguration::Files& input, const NativeTaskControl* control, DiffSettingsFile file = DiffSettingsFile::Shared)
{
    detail::task_checkpoint(control);
    if (input.empty()) return {};
    // The writer splits decisions into parts, so how many and how large they are grows with the project.
    std::size_t bytes = 0;
    for (const auto& [path, text] : input) {
        need(is_diff_configuration_path(path), "unrecognized file " + path);
        // Raw settings layers were checked before merging. Formatting can lengthen a line by escaping it.
        if (path != "diff.toml") raw_limits(text, true);
        bytes += text.size();
    }
    const auto setting_node = [&](const toml::node& node, const std::string& key) {
        try { return settings_path(text(node), file); }
        catch (const ValidationError& error) {
            throw ValidationError(std::string(file == DiffSettingsFile::Shared ? "diff.toml: " : ".local/diff.toml: ") + key + ": " + error.what());
        }
    };
    auto result = std::make_shared<DiffConfigurationData>();
    result->files = input; // Seal public aliases before any progress callback.
    result->retained = bytes + input.size() * 256;
    const auto charge = [&](std::size_t amount) {
        need(amount <= std::numeric_limits<std::size_t>::max() - result->retained, "The memory size exceeds the supported range");
        result->retained += amount;
    };
    detail::task_progress(control, "diff-settings", 0, input.size());
    if (const auto root = result->files.find("diff.toml"); root != result->files.end()) {
        toml::table table;
        try { table = toml::parse(root->second); }
        catch (const toml::parse_error&) { throw ValidationError("Diff settings: malformed TOML"); }
        closed(table, {"schema_version", "source_root", "rebuilt_root", "units", "criteria", "padding", "masks",
                       "build", "linked", "original", "library_paths"});
        const auto* version = table["schema_version"].as_integer();
        need(!table.contains("schema_version") || (version && (version->get() == 1 || version->get() == 2)), "unsupported schema_version");
        for (auto [name, destination] : {std::pair{"original", &result->original}, std::pair{"source_root", &result->source_root}, {"rebuilt_root", &result->rebuilt_root}})
            if (const auto* node = table.get(name)) { *destination = setting_node(*node, name); charge(destination->size()); }
        if (const auto* node = table.get("library_paths")) {
            const auto* paths=node->as_array();need(paths!=nullptr,"library_paths must be an array");
            for(const auto& value:*paths){auto path=setting_node(value,"library_paths");charge(path.size()+64);result->library_paths.push_back(std::move(path));}
        }
        if (const auto* node = table.get("units")) {
            const auto* units = node->as_table(); need(units != nullptr, "invalid units table");
            for (const auto& [key, value] : *units) {
                detail::task_checkpoint(control);
                const auto* unit = value.as_table(); need(unit != nullptr, "unit must be a table");
                atom(key.str());
                closed(*unit, {"object_path", "source_path", "complete", "type_pdb_path", "build_command"});
                DiffUnitSettings settings;
                for (auto [name, destination] : {std::pair{"object_path", &settings.object_path},
                                                 {"source_path", &settings.source_path},
                                                 {"type_pdb_path", &settings.type_pdb_path}})
                    if (const auto* field = unit->get(name)) { *destination = setting_node(*field, "units." + std::string(key.str()) + "." + name); }
                if (const auto* field = unit->get("complete")) {
                    const auto* boolean = field->as_boolean(); need(boolean != nullptr, "complete must be boolean"); settings.complete = boolean->get();
                }
                if (const auto* field = unit->get("build_command")) settings.build_command = text(*field, 32000);
                charge(sizeof(DiffUnitSettings) + key.str().size() + settings.object_path.size() +
                       settings.source_path.size() + settings.type_pdb_path.size() + settings.build_command.size() + 128);
                result->units.emplace(std::string(key.str()), std::move(settings));
            }
        }
        if (const auto* node = table.get("build")) {
            const auto* commands = node->as_table();
            need(commands != nullptr, "build must be a table");
            closed(*commands, {"all", "unit", "command", "run_in", "object_command", "timeout_minutes", "environment"});
            if (const auto* field = commands->get("command")) result->command = text(*field,32000);
            if (const auto* field = commands->get("object_command")) { result->object_command = text(*field, 32000); charge(result->object_command.size()); }
            if (const auto* field = commands->get("timeout_minutes")) {
                const auto* integer = field->as_integer();
                need(integer != nullptr && integer->get() >= 1 && integer->get() <= 1440, "build.timeout_minutes must be a whole number from 1 to 1440");
                result->timeout_minutes = static_cast<int>(integer->get());
            }
            if (const auto* environment_node = commands->get("environment")) {
                need(file == DiffSettingsFile::ThisMachine, "build.environment belongs in .local/diff.toml");
                const auto* environment = environment_node->as_table();
                need(environment != nullptr, "build.environment must be a table");
                closed(*environment, {"toolchain", "root"});
                const auto* toolchain = environment->get("toolchain");
                const auto* install_root = environment->get("root");
                need(toolchain != nullptr && install_root != nullptr, "build.environment needs toolchain and root");
                DiffBuildEnvironment value{text(*toolchain), setting_node(*install_root, "build.environment.root")};
                need(value.toolchain == "msvc6" || value.toolchain == "msvc5", "build.environment.toolchain must be msvc6 or msvc5");
                charge(value.root.size() + 64);
                result->build_environment = std::move(value);
            }
            if (const auto* field = commands->get("run_in")) {
                result->run_in = field->value<std::string>() == std::string{}
                                     ? std::string{} : setting_node(*field, "build.run_in");
            }
            for (const auto& [scope, value] : *commands) {
                if (scope == "command" || scope == "run_in" || scope == "object_command" || scope == "timeout_minutes" ||
                    scope == "environment") continue;
                const auto* command = value.as_table();
                need(command != nullptr, "build command must be a table");
                closed(*command, {"program", "arguments", "directory"});
                DiffBuildCommand parsed;
                const auto* program = command->get("program");
                need(program != nullptr, "build command needs a program");
                parsed.program = setting_node(*program, "build." + std::string(scope.str()) + ".program");
                if (const auto* field = command->get("directory")) parsed.directory = setting_node(*field, "build." + std::string(scope.str()) + ".directory");
                const auto* args_node = command->get("arguments");
                need(args_node != nullptr && args_node->is_array(), "build command needs an arguments array");
                const auto& args = *args_node->as_array();
                need(args.size() <= 4096, "too many build arguments");
                for (const auto& arg : args) {
                    const auto* string = arg.as_string();
                    need(string != nullptr, "build arguments must be strings");
                    parsed.arguments.push_back(string->get());
                }
                validate_diff_build_command(parsed);
                std::size_t retained = sizeof(DiffBuildCommand) + parsed.program.size() + parsed.directory.size() + 256;
                for (const auto& arg : parsed.arguments) retained += sizeof(std::string) + arg.size();
                charge(retained);
                result->build_commands.emplace(std::string(scope.str()), std::move(parsed));
            }
        }
        if (const auto* node = table.get("criteria")) {
            const auto* criteria = node->as_table(); need(criteria != nullptr, "criteria must be a table");
            closed(*criteria, {"name", "mapped_address", "data_value", "addend", "storage", "type", "relax_externals"});
            auto& c = result->preferences;
            for (auto [name, destination] : {std::pair{"name", &c.name}, {"mapped_address", &c.mapped_address}, {"data_value", &c.data_value},
                {"addend", &c.addend}, {"storage", &c.storage}, {"type", &c.type}, {"relax_externals", &c.relax_externals}})
                if (const auto* field = criteria->get(name)) {
                    const auto* boolean = field->as_boolean(); need(boolean != nullptr, "criterion must be boolean"); *destination = boolean->get();
                }
        }
        if (const auto* node = table.get("linked")) {
            const auto* paths = node->as_table();
            need(paths != nullptr, "linked must be a table");
            closed(*paths, {"image_path", "map_path", "inputs_path", "resource_inputs_path"});
            for (auto [name, destination] : {std::pair{"image_path", &result->linked.image_path},
                                             {"map_path", &result->linked.map_path},
                                             {"inputs_path", &result->linked.inputs_path},
                                             {"resource_inputs_path", &result->linked.resource_inputs_path}})
                if (const auto* field = paths->get(name)) {
                    *destination = setting_node(*field, "linked." + std::string(name));
                }
        }
        if (const auto* node = table.get("masks")) {
            const auto* masks = node->as_table(); need(masks != nullptr, "masks must be a table");
            closed(*masks, {"enabled", "confirmation_bytes", "rules"});
            if (const auto* field = masks->get("enabled")) {
                const auto* boolean = field->as_boolean(); need(boolean != nullptr, "masks.enabled must be boolean");
                result->mask_policy.enabled = boolean->get();
            }
            if (const auto* field = masks->get("confirmation_bytes")) {
                const auto* integer = field->as_integer();
                need(integer != nullptr && integer->get() > 0, "masks.confirmation_bytes must be a positive integer");
                result->mask_policy.confirmation_bytes = static_cast<std::uint64_t>(integer->get());
            }
            validate_diff_mask_policy(result->mask_policy);
            if (const auto* field = masks->get("rules")) {
                const auto* rules = field->as_table();
                need(rules != nullptr, "masks.rules must be a table");
                for (const auto& [key, value] : *rules) {
                    if (key.str() == "confirmed_large")
                        continue;
                    bool known = false;
                    for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
                        if (key.str() != diff_mask_rule_name(static_cast<DiffMaskRule>(i)))
                            continue;
                        const auto* boolean = value.as_boolean();
                        need(boolean != nullptr, "mask rule must be boolean");
                        result->mask_rules.enabled[i] = boolean->get();
                        known = true;
                    }
                    need(known, "unknown PE mask rule " + std::string(key.str()));
                }
                if (const auto* confirmed = rules->get("confirmed_large")) {
                    const auto* array = confirmed->as_array();
                    need(array != nullptr && array->size() <= diff_mask_rule_count, "invalid rule acknowledgments");
                    for (const auto& value : *array) {
                        const auto name = text(value);
                        bool known = false;
                        for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
                            if (name != diff_mask_rule_name(static_cast<DiffMaskRule>(i)))
                                continue;
                            need(!result->mask_rules.confirmed_large[i], "duplicate rule acknowledgment");
                            result->mask_rules.confirmed_large[i] = true;
                            known = true;
                        }
                        need(known, "unknown acknowledged rule");
                    }
                }
                validate_diff_mask_rules(result->mask_rules);
            }
        }
        if (const auto* node = table.get("padding")) {
            result->preferences.padding = text(*node);
            need(result->preferences.padding == "ignore" || result->preferences.padding == "report"
                || result->preferences.padding == "objdiff", "invalid padding policy");
        }
    }
    std::set<std::string> ids;
    std::set<std::pair<std::string, std::string>> targets, bases, own_symbols;
    for (const auto& [path, content] : result->files) {
        detail::task_checkpoint(control);
        const auto kind = family(path);
        if (kind == "configuration") continue;
        const auto rows = parse_csv(content);
        if (kind == "masks") {
            const std::vector<std::string> header{"id",     "image_sha256", "unit",  "location",
                                                  "symbol", "offset",       "size",  "side",
                                                  "kind",   "note",         "patch", "confirmed_large"};
            need(!rows.empty() && rows.front() == header && rows.size() <= 4097, "invalid masks header or row limit");
            for (std::size_t i = 1; i < rows.size(); ++i) {
                detail::task_checkpoint(control);
                const auto& row = rows[i];
                need(row.size() == header.size(), "wrong mask column count");
                std::size_t row_bytes = sizeof(DiffMask) + 128;
                for (const auto& field : row)
                    row_bytes += field.size();
                charge(row_bytes);
                const auto number = [&](std::string_view value) {
                    int base = 10;
                    if (value.starts_with("0x")) {
                        base = 16;
                        value.remove_prefix(2);
                    }
                    std::uint64_t number_value = 0;
                    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), number_value, base);
                    need(!value.empty() && parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size(),
                         "invalid mask offset or size");
                    return number_value;
                };
                DiffMask mask;
                mask.id = row[0];
                mask.image_sha256 = row[1];
                mask.unit = row[2];
                mask.symbol = row[4];
                mask.offset = number(row[5]);
                mask.size = number(row[6]);
                mask.note = row[9];
                mask.patch = row[10];
                const auto enumeration = [&](auto values, std::string_view text, auto name) {
                    for (const auto value : values)
                        if (name(value) == text)
                            return value;
                    throw ValidationError("Diff settings: invalid mask enum");
                };
                mask.location =
                    enumeration(std::array{DiffMaskLocation::File, DiffMaskLocation::Rva, DiffMaskLocation::Symbol},
                                row[3], diff_mask_location_name);
                mask.side = enumeration(std::array{DiffMaskSide::Target, DiffMaskSide::Base, DiffMaskSide::Both},
                                        row[7], diff_mask_side_name);
                mask.kind = enumeration(std::array{DiffMaskKind::Timestamp, DiffMaskKind::Debug,
                                                   DiffMaskKind::HeaderSlack, DiffMaskKind::CompilerJunk,
                                                   DiffMaskKind::Unsolved, DiffMaskKind::PostLinkPatch},
                                        row[8], diff_mask_kind_name);
                need(row[11] == "true" || row[11] == "false", "mask confirmation must be true or false");
                mask.confirmed_large = row[11] == "true";
                validate_diff_mask(mask, result->mask_policy);
                need(ids.insert(mask.id).second, "duplicate decision ID");
                result->masks.push_back(std::move(mask));
            }
            continue;
        }
        if (kind == "own") {
            need(!rows.empty() && rows.front() == std::vector<std::string>{"id", "object", "symbol", "note"}
                 && rows.size() <= 4097, "invalid own header or row limit");
            for (std::size_t i=1; i<rows.size(); ++i) {
                detail::task_checkpoint(control);
                const auto& row=rows[i]; need(row.size()==4, "wrong own column count");
                atom(row[0]); atom(row[1]); atom(row[2]);
                need(row[1].starts_with("object:") && row[1].size()>7, "own mark needs an object key");
                need(row[3].size()<=4096, "own note is oversized");
                for(unsigned char c:row[3]) need(c>=32 && c!=127, "control character in own note");
                need(ids.insert(row[0]).second, "duplicate decision ID");
                need(own_symbols.emplace(row[1],row[2]).second, "duplicate own symbol");
                charge(512+row[0].size()+row[1].size()+row[2].size()+row[3].size());
                result->own.push_back({row[0],row[1],row[2],row[3]});
            }
            continue;
        }
        const std::vector<std::string> header = kind == "pairs"
                                                    ? std::vector<std::string>{"id", "unit", "target", "base_symbol"}
                                                    : std::vector<std::string>{"id", "unit", "target", "note"};
        need(!rows.empty() && rows.front() == header && rows.size() <= 4097, "invalid CSV header or row limit");
        for (std::size_t i = 1; i < rows.size(); ++i) {
            detail::task_checkpoint(control);
            const auto& row = rows[i]; need(row.size() == 4, "wrong decision column count");
            for (const auto& field : row) atom(field);
            charge(512 + row[0].size() + row[1].size() + row[2].size() + row[3].size());
            need(ids.insert(row[0]).second, "duplicate decision ID");
            if (kind == "pairs") {
                need(targets.emplace(row[1], row[2]).second && bases.emplace(row[1], row[3]).second,
                    "manual pairs must be one-to-one within a unit");
                result->pairs.push_back({row[0], row[1], row[2], row[3]});
            } else result->ignored.push_back({row[0], row[1], row[2], row[3]});
        }
    }
    detail::task_checkpoint(control);
    return DiffConfiguration(std::move(result));
}
DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& input, const NativeTaskControl* control)
{
    return parse_diff_configuration(input, std::string_view{}, control);
}
DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& input, std::string_view local,
                                            const NativeTaskControl* control)
{
    return parse_diff_configuration(input, local, control, nullptr);
}
DiffConfiguration parse_diff_configuration(const DiffConfiguration::Files& input, std::string_view local,
                                            const NativeTaskControl* control, const DiffConfiguration* previous, bool from_writer)
{
    detail::task_checkpoint(control);
    if (previous && input == previous->files() && local == previous->local_text()) return *previous;
    if (input.empty() && local.empty() && !(previous && previous->data_ && !previous->data_->local_read_problem.empty())) return {};
    const auto shared = input;
    const std::string local_bytes(local);
    const auto sealed_previous = previous ? *previous : DiffConfiguration{};
    if (previous) previous = &sealed_previous;
    std::string shared_problem, local_problem;
    std::vector<DiffSettingsProblem> problems;
    bool build_problem = false, local_build_problem = false;
    const std::function<toml::table(std::string_view, bool)> layer = [&](std::string_view raw, bool machine) {
        toml::table table;
        if (raw.empty()) return table;
        const std::string filename = machine ? ".local/diff.toml" : "diff.toml";
        const auto report = [&](std::size_t line, const std::string& message,
            DiffSettingsProblemCode code = DiffSettingsProblemCode::Other, std::size_t column = 0) {
            problems.push_back({filename, line ? line : 1, message, code, column});
            auto& summary = machine ? local_problem : shared_problem;
            if (!summary.empty()) summary += "\n" + filename + " ";
            summary += "line " + std::to_string(line ? line : 1) + ": " + message;
        };
        try {
            const auto normalized = normalized_settings(raw);
            raw_limits(normalized, false);
            try { table = toml::parse(normalized); }
            catch (const toml::parse_error& error) {
                if (machine) {
                    const auto column = error.source().begin.column;
                    report(error.source().begin.line, "malformed TOML (column " + std::to_string(column) + ")",
                        DiffSettingsProblemCode::MalformedToml, column);
                    build_problem = true; local_build_problem = true; return toml::table{};
                }
                throw ValidationError(filename + " line " + std::to_string(error.source().begin.line)
                    + " column " + std::to_string(error.source().begin.column) + ": malformed TOML");
            }
            const auto* version = table["schema_version"].as_integer();
            if(table.contains("schema_version") && !(version && (version->get()==1 || version->get()==2))) {
                const auto line=table.get("schema_version")->source().begin.line;
                if(!machine)throw ValidationError(filename+" line "+std::to_string(line)+": unsupported schema_version");
                report(line,"schema_version: unsupported version");build_problem=true;local_build_problem=true;return toml::table{};
            }
            detail::sanitize_hand_settings(table, machine ? DiffSettingsFile::ThisMachine : DiffSettingsFile::Shared, report);
            // Acknowledgments can depend on a rule in the other layer. Check their
            // enabled-rule relationship after merging, without discarding valid siblings.
            auto validation = table;
            if (auto *rules = validation["masks"]["rules"].as_table())
                rules->erase("confirmed_large");
            auto nonbuild = validation; nonbuild.erase("build");
            (void)parse_diff_configuration_core({{"diff.toml",formatted(nonbuild)}},control,machine?DiffSettingsFile::ThisMachine:DiffSettingsFile::Shared);
            if (table.contains("build")) {
                try { (void)parse_diff_configuration_core({{"diff.toml", formatted(validation)}}, control, machine ? DiffSettingsFile::ThisMachine : DiffSettingsFile::Shared); }
                catch (const ValidationError& error) {
                    build_problem = true; if (machine) local_build_problem = true;
                    report(table.get("build")->source().begin.line, error.what()); table.erase("build");
                }
            }
        } catch (const ValidationError& error) {
            if (!machine) throw;
            report(1, error.what()); build_problem = true; local_build_problem = true; table.clear();
        }
        return table;
    };
    auto shared_table = layer(shared.contains("diff.toml") ? shared.at("diff.toml") : std::string_view{}, false);
    const bool reuse_local = previous && previous->data_ && previous->data_->local_values
        && local_bytes == previous->local_text();
    const auto local_values = reuse_local ? previous->data_->local_values
        : std::make_shared<const toml::table>(layer(local_bytes, true));
    const auto& local_table = *local_values;
    if (reuse_local) {
        local_problem = previous->data_->local_layer_problem;
        problems.insert(problems.end(), previous->data_->local_source_problems.begin(), previous->data_->local_source_problems.end());
        local_build_problem = previous->data_->local_build_problem;
        build_problem = build_problem || local_build_problem;
    }
    std::vector<DiffSettingsProblem> local_source_problems;
    for(const auto& problem:problems)if(problem.file==".local/diff.toml")local_source_problems.push_back(problem);
    auto effective = shared_table;
    // run_in, command and object_command travel together. run_in alone cannot change another layer's command.
    auto machine = local_table;
    if (auto* build = machine["build"].as_table()) {
        if (local_build_group(*build)) {
            if (auto* shared_build = effective["build"].as_table())
                for (const auto key : build_group_keys) shared_build->erase(key);
        } else build->erase("run_in");
    }
    const auto local_parse_problem = local_problem;
    merge_settings(effective, machine);
    if (auto *rules = effective["masks"]["rules"].as_table()) {
        if (auto *entries = (*rules)["confirmed_large"].as_array()) {
            const bool from_local = local_table["masks"]["rules"]["confirmed_large"].is_array();
            const std::string filename = from_local ? ".local/diff.toml" : "diff.toml";
            for (std::size_t n = 0; n < entries->size();) {
                const auto name = (*entries)[n].value<std::string>().value();
                if ((*rules)[name].value<bool>().value_or(false)) { ++n; continue; }
                const auto source_line = (*entries)[n].source().begin.line;
                const std::size_t line = source_line ? source_line : 1;
                const std::string message = "masks.rules.confirmed_large: PE mask rules: large-range acknowledgment requires an enabled rule";
                problems.push_back({filename, line, message});
                auto &summary = from_local ? local_problem : shared_problem;
                if (!summary.empty()) summary += "\n" + filename + " ";
                summary += "line " + std::to_string(line) + ": " + message;
                entries->erase(entries->cbegin() + static_cast<std::ptrdiff_t>(n));
            }
        }
    }
    if (build_problem) { effective.erase("build"); strip_unit_build_commands(effective); }
    auto files = shared;
    if (shared.contains("diff.toml") || !local_bytes.empty()) files["diff.toml"] = formatted(effective);
    DiffConfiguration parsed;
    try { parsed = parse_diff_configuration_core(files, control, DiffSettingsFile::ThisMachine); }
    catch (const ValidationError& error) {
        if (local_bytes.empty()) throw;
        // Conflicting local decisions fail closed, including build commands.
        auto fallback = shared_table;
        fallback.erase("build");
        strip_unit_build_commands(fallback);
        auto fallback_files = shared;
        fallback_files["diff.toml"] = formatted(fallback);
        parsed = parse_diff_configuration_core(fallback_files, control, DiffSettingsFile::ThisMachine);
        effective=std::move(fallback);
        build_problem = true;
        const auto* source_masks = local_table["masks"].as_table();
        const auto line = source_masks ? source_masks->source().begin.line : 1;
        const auto message = std::string(error.what());
        if (!local_problem.empty()) local_problem += "\n.local/diff.toml ";
        local_problem += "line " + std::to_string(line ? line : 1) + ": " + message;
        problems.push_back({".local/diff.toml",line ? line : 1,message});
        machine.clear();
    }
    auto result = parsed.data_ ? std::make_shared<DiffConfigurationData>(*parsed.data_) : std::make_shared<DiffConfigurationData>();
    result->problems = std::move(problems);
    result->local_source_problems = std::move(local_source_problems);
    result->files = shared;
    result->local_text = local_bytes;
    result->local_values = local_values;
    result->local_layer_problem = local_parse_problem;
    result->local_build_problem = local_build_problem;
    result->local_problem = local_problem.empty() ? "" : ".local/diff.toml " + local_problem;
    result->problem = shared_problem.empty() ? "" : "diff.toml " + shared_problem;
    const auto warn_rewrite = [&](const std::string& filename, std::string_view before, std::string_view after) {
        if (!detail::settings_comments_removed(before,after)) return;
        const std::string message="Changing these settings may have removed comments. Undo to restore them.";
        result->problems.push_back({filename,1,message,DiffSettingsProblemCode::CommentsRemoved});
        auto& summary=result->problem;
        if(!summary.empty())summary+='\n';summary+=filename+" line 1: "+message;
    };
    if(previous && from_writer) {
        const auto before=previous->files().find("diff.toml"),after=shared.find("diff.toml");
        if(before!=previous->files().end() && after!=shared.end())warn_rewrite("diff.toml",before->second,after->second);
        warn_rewrite(".local/diff.toml",previous->local_text(),local_bytes);
    }
    if (previous && previous->data_ && local_bytes == previous->local_text() && !previous->data_->local_read_problem.empty()) {
        result->local_read_problem = previous->data_->local_read_problem;
        result->local_problem = result->local_read_problem;
        clear_build_settings(*result);
        build_problem = true;
    }
    setting_origins(shared_table, result->origins, DiffSettingsFile::Shared);
    setting_origins(machine, result->origins, DiffSettingsFile::ThisMachine);
    if (const auto* build = machine["build"].as_table()) {
        if (local_build_group(*build))
            for (const auto key : build_group_keys) result->origins["build." + std::string(key)] = DiffSettingsFile::ThisMachine;
        for (const auto scope : {"all", "unit"}) if (build->contains(scope))
            for (const auto field : {"program", "arguments", "directory"})
                result->origins["build." + std::string(scope) + "." + field] = DiffSettingsFile::ThisMachine;
    }
    auto digest_files = shared;
    if (!local_bytes.empty()) digest_files[".local/diff.toml"] = local_bytes;
    result->digest = detail::project_files_digest(digest_files, control);
    auto comparison_files=shared;comparison_files.erase("diff.toml");
    auto comparison_settings=effective;comparison_settings.erase("schema_version");comparison_settings.erase("library_paths");
    // Build setup keys added after 0.4.3 change no comparison. The older [build] keys stay, so saved digests stay valid.
    if(auto* build=comparison_settings["build"].as_table())for(const auto key:{"object_command","timeout_minutes","environment"})build->erase(key);
    strip_unit_build_commands(comparison_settings);prune_empty_settings(comparison_settings);
    if(!comparison_settings.empty())comparison_files["diff.toml"]=formatted(comparison_settings);
    result->comparison_digest=detail::project_files_digest(comparison_files,control);
    const bool machine_libraries=local_table.contains("library_paths");
    const auto* library_sources=(machine_libraries?local_table:shared_table)["library_paths"].as_array();
    if(library_sources)for(const auto& value:*library_sources) {
        const auto line=value.source().begin.line;
        result->library_sources.push_back({machine_libraries?".local/diff.toml":"diff.toml",line?line:1,{}});
        result->retained+=sizeof(DiffSettingsProblem)+64;
    }
    result->retained += local_bytes.size() * 3 + result->local_problem.size() + result->problem.size();
    for (const auto& [key, file] : result->origins) { (void)file; result->retained += key.size() + 128; }
    return DiffConfiguration(std::move(result));
}
std::span<const DiffSettingsProblem> DiffConfiguration::problems() const noexcept { return data_ ? std::span<const DiffSettingsProblem>(data_->problems) : std::span<const DiffSettingsProblem>{}; }
bool DiffConfiguration::has_shared_files() const noexcept { return data_ && !data_->files.empty(); }
const std::string& DiffConfiguration::local_text() const { static const std::string empty; return data_ ? data_->local_text : empty; }
const std::string& DiffConfiguration::local_problem() const { static const std::string empty; return data_ ? data_->local_problem : empty; }
const std::string& DiffConfiguration::local_read_problem() const { static const std::string empty; return data_ ? data_->local_read_problem : empty; }
bool detail::diff_library_paths_are_set(const DiffConfiguration &config)
{
    if (!config.library_paths().empty() || config.origin("library_paths") == DiffSettingsFile::ThisMachine)
        return true;
    const auto source = config.files().find("diff.toml");
    if (source == config.files().end())
        return false;
    try
    {
        const auto table = diffzilla::detail::settings_source_table(source->second);
        const auto *array = table["library_paths"].as_array();
        return array && array->empty();
    }
    catch (const toml::parse_error &)
    {
        return false;
    }
    catch (const ValidationError &)
    {
        return false;
    }
}
std::vector<detail::BuildFileValue> detail::diff_build_file_values(const DiffConfiguration &configuration,
                                                                   std::string_view key)
{
    std::vector<BuildFileValue> values;
    const auto read = [&](std::string_view contents, DiffSettingsFile file) {
        if (contents.empty())
            return;
        try
        {
            const auto table = settings_source_table(contents);
            if (const auto value = table["build"][key].value<std::string>())
            {
                values.push_back({*value, file});
                if (key == "run_in")
                {
                    try
                    {
                        values.push_back({settings_path(*value, DiffSettingsFile::ThisMachine), file});
                    }
                    catch (const ValidationError &)
                    {
                    }
                }
            }
        }
        catch (const toml::parse_error &)
        {
        }
        catch (const ValidationError &)
        {
        }
    };
    const auto found = configuration.files().find("diff.toml");
    if (found != configuration.files().end())
        read(found->second, DiffSettingsFile::Shared);
    read(configuration.local_text(), DiffSettingsFile::ThisMachine);
    return values;
}
const std::string& DiffConfiguration::problem() const { static const std::string empty; return data_ ? data_->problem : empty; }
const std::string& DiffConfiguration::command() const { static const std::string empty; return data_ ? data_->command : empty; }
const std::string& DiffConfiguration::run_in() const { static const std::string empty; return data_ ? data_->run_in : empty; }
const std::string& DiffConfiguration::object_command() const { static const std::string empty; return data_ ? data_->object_command : empty; }
std::optional<int> DiffConfiguration::build_timeout_minutes() const { return data_ ? data_->timeout_minutes : std::nullopt; }
const std::optional<DiffBuildEnvironment>& DiffConfiguration::build_environment() const
{
    static const std::optional<DiffBuildEnvironment> none;
    return data_ ? data_->build_environment : none;
}
const std::string& DiffConfiguration::comparison_digest() const { static const std::string empty=detail::project_files_digest({});return data_?data_->comparison_digest:empty; }
std::span<const std::string> DiffConfiguration::library_paths() const noexcept { return data_?std::span<const std::string>(data_->library_paths):std::span<const std::string>{}; }
std::span<const DiffSettingsProblem> DiffConfiguration::library_path_sources() const noexcept { return data_?std::span<const DiffSettingsProblem>(data_->library_sources):std::span<const DiffSettingsProblem>{}; }
const std::string& DiffConfiguration::digest() const
{
    static const std::string empty = detail::project_files_digest({});
    return data_ ? data_->digest : empty;
}
DiffSettingsFile DiffConfiguration::origin(std::string_view key) const
{
    if (data_) { const auto found = data_->origins.find(std::string(key)); if (found != data_->origins.end()) return found->second; }
    return DiffSettingsFile::Shared;
}
DiffConfiguration with_local_text(const DiffConfiguration& configuration, std::string_view local, std::string_view problem)
{
    if (configuration.local_text() == local && configuration.local_problem() == problem) return configuration;
    const bool clear_read_problem = problem.empty() && configuration.data_ && !configuration.data_->local_read_problem.empty();
    auto parsed = parse_diff_configuration(configuration.files(), local, nullptr, clear_read_problem ? nullptr : &configuration);
    if (problem.empty()) return parsed;
    auto data = parsed.data_ ? std::make_shared<DiffConfigurationData>(*parsed.data_) : std::make_shared<DiffConfigurationData>();
    data->local_problem = problem;
    data->local_read_problem = problem;
    clear_build_settings(*data);
    if (data->digest.empty()) data->digest = detail::project_files_digest(configuration.files());
    return DiffConfiguration(std::move(data));
}
DiffConfiguration with_local_text(const DiffConfiguration& configuration, std::string_view local)
{
    if (configuration.local_text() == local) return configuration;
    return with_local_text(configuration, local, {});
}
DiffConfiguration with_effective_preferences(const DiffConfiguration& configuration, const DiffPreferences& preferences)
{
    auto data = configuration.data_ ? std::make_shared<DiffConfigurationData>(*configuration.data_)
        : std::make_shared<DiffConfigurationData>();
    data->preferences = preferences;
    data->digest = configuration.digest();
    data->comparison_digest = configuration.comparison_digest();
    return DiffConfiguration(std::move(data));
}
DiffConfiguration without_local_setting(const DiffConfiguration& configuration, std::string_view key)
{
    if (configuration.local_text().empty()) return configuration;
    auto table = local_table_for_edit(configuration.local_text());
    toml::table* destination = &table;
    for (;;) {
        const auto dot = key.find('.');
        if (dot == key.npos) { destination->erase(key); break; }
        destination = (*destination)[key.substr(0, dot)].as_table();
        if (!destination) return configuration;
        key.remove_prefix(dot + 1);
    }
    prune_empty_settings(table);
    return parse_diff_configuration(configuration.files(), local_replacement(preserve_settings(configuration.local_text(), settings_style(formatted(table), configuration.local_text()))), nullptr, &configuration, true);
}
DiffConfiguration with_diff_setting(const DiffConfiguration& configuration, const std::vector<std::string>& key,
                                    const DiffSettingValue& value, DiffSettingsFile file)
{
    need(!key.empty(), "Missing setting name");
    const bool local = file == DiffSettingsFile::ThisMachine;
    const auto found = configuration.files().find("diff.toml");
    const auto before = local ? configuration.local_text() : found == configuration.files().end() ? std::string{} : found->second;
    auto table = local ? local_table_for_edit(before) : before.empty() ? toml::table{} : settings_for_edit(before);
    auto* destination = &table;
    for (std::size_t n = 0; n + 1 < key.size(); ++n) {
        if (!destination->contains(key[n])) destination->insert(key[n], toml::table{});
        destination = (*destination)[key[n]].as_table();
        need(destination != nullptr, std::string(local ? "Cannot safely update This machine's settings: "
                                                       : "Cannot safely update Shared settings: ") +
                                         key[n] + " is not a settings group.");
    }
    std::visit([&](const auto& item) {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, std::monostate>) destination->erase(key.back());
        else if constexpr (std::is_same_v<T, std::vector<std::string>>) {
            toml::array paths;
            for (const auto& path : item) paths.push_back(settings_path(path, file));
            destination->insert_or_assign(key.back(), std::move(paths));
        } else destination->insert_or_assign(key.back(), item);
    }, value);
    prune_empty_settings(table);
    if (!table.contains("schema_version") && !table.empty()) table.insert("schema_version", 1);
    auto after = preserve_settings(before, settings_style(formatted(table), before));
    auto files = configuration.files();
    if (local) {
        const auto checked =
            parse_diff_configuration(files, local_replacement(after), nullptr, &configuration);
        for (const auto &problem : checked.problems())
        {
            if (problem.file != ".local/diff.toml")
                continue;
            const bool existed = std::ranges::any_of(configuration.problems(), [&](const auto &old) {
                return old.file == problem.file && old.message == problem.message;
            });
            need(existed, "Cannot safely update This machine's settings: " + problem.message);
        }
        return parse_diff_configuration(files, local_replacement(after), nullptr, &configuration, true);
    }
    files["diff.toml"] = std::move(after);
    return parse_diff_configuration(files, configuration.local_text(), nullptr, &configuration, true);
}
const DiffConfiguration::Files& DiffConfiguration::files() const { static const Files empty; return data_ ? data_->files : empty; }
const std::map<StableId, DiffUnitSettings>& DiffConfiguration::units() const { static const std::map<StableId, DiffUnitSettings> empty; return data_ ? data_->units : empty; }
const std::string& DiffConfiguration::original() const { static const std::string empty; return data_ ? data_->original : empty; }
const std::string& DiffConfiguration::source_root() const { static const std::string empty; return data_ ? data_->source_root : empty; }
const std::string& DiffConfiguration::rebuilt_root() const { static const std::string empty; return data_ ? data_->rebuilt_root : empty; }
const std::map<std::string, DiffBuildCommand>& DiffConfiguration::build_commands() const
{
    static const std::map<std::string, DiffBuildCommand> empty;
    return data_ ? data_->build_commands : empty;
}
const DiffPreferences& DiffConfiguration::preferences() const { static const DiffPreferences defaults; return data_ ? data_->preferences : defaults; }
DiffConfiguration detail::scoped_scoring_settings(const DiffConfiguration& full, DiffConfiguration::Files decisions,
    std::span<const StableId> unit_keys, const NativeTaskControl* control)
{
    const auto prune_units = [&](std::string_view text) {
        if (text.empty()) return std::string{};
        auto table = settings_source_table(text);
        bool changed = false;
        for (const auto name : {"units", "objects"}) {
            auto* entries = table[name].as_table();
            if (!entries) continue;
            for (auto entry = entries->begin(); entry != entries->end();) {
                if (std::ranges::find(unit_keys, entry->first.str()) != unit_keys.end()) {
                    ++entry;
                } else {
                    entry = entries->erase(entry);
                    changed = true;
                }
            }
            if (entries->empty()) table.erase(name);
        }
        return changed ? formatted(table) : std::string(text);
    };
    try {
        for (const auto& [path, bytes] : full.files()) {
            const auto kind = family(path);
            if (kind == "pairs" || kind == "masks") continue;
            decisions.emplace(path, path == "diff.toml" ? prune_units(bytes) : bytes);
        }
        return parse_diff_configuration(decisions, prune_units(full.local_text()), control);
    } catch (const toml::parse_error& error) {
        throw ValidationError(std::string(error.description()));
    }
}

std::span<const DiffPair> DiffConfiguration::pairs() const noexcept { return data_ ? std::span<const DiffPair>(data_->pairs) : std::span<const DiffPair>{}; }
std::span<const DiffIgnore> DiffConfiguration::ignored() const noexcept { return data_ ? std::span<const DiffIgnore>(data_->ignored) : std::span<const DiffIgnore>{}; }
std::span<const DiffOwn> DiffConfiguration::own() const noexcept { return data_ ? std::span<const DiffOwn>(data_->own) : std::span<const DiffOwn>{}; }
std::span<const DiffMask> DiffConfiguration::masks() const noexcept { return data_ ? std::span<const DiffMask>(data_->masks) : std::span<const DiffMask>{}; }
const DiffMaskPolicy& DiffConfiguration::mask_policy() const noexcept { static const DiffMaskPolicy defaults; return data_ ? data_->mask_policy : defaults; }
const DiffLinkedSettings& DiffConfiguration::linked() const noexcept
{
    static const DiffLinkedSettings defaults;
    return data_ ? data_->linked : defaults;
}
const DiffMaskRules& DiffConfiguration::mask_rules() const noexcept
{
    static const DiffMaskRules defaults;
    return data_ ? data_->mask_rules : defaults;
}
std::size_t DiffConfiguration::retained_bytes() const noexcept { return data_ ? data_->retained : 0; }
bool operator==(const DiffConfiguration& a, const DiffConfiguration& b)
{
    if (a.data_ == b.data_) return true;
    if (!a.data_ || !b.data_) return false;
    return a.data_->files == b.data_->files && a.data_->local_text == b.data_->local_text;
}
DiffConfiguration with_diff_preferences(const DiffConfiguration& configuration, const DiffPreferences& p, DiffSettingsFile target)
{
    const auto& old_preferences = configuration.preferences();
    if(p.name==old_preferences.name && p.mapped_address==old_preferences.mapped_address && p.data_value==old_preferences.data_value
        && p.addend==old_preferences.addend && p.storage==old_preferences.storage && p.type==old_preferences.type
        && p.relax_externals==old_preferences.relax_externals && p.padding==old_preferences.padding) return configuration;
    if (target == DiffSettingsFile::ThisMachine) {
        need(p.padding == "ignore" || p.padding == "report" || p.padding == "objdiff", "invalid padding policy");
        return edit_local_table(configuration, [&](toml::table& table) {
            const auto& old = configuration.preferences();
            if (p.padding != old.padding) table.insert_or_assign("padding", p.padding);
            const auto set = [&](std::string_view key, bool value, bool before) {
                if (value == before) return;
                if (!table.contains("criteria")) table.insert("criteria", toml::table{});
                table["criteria"].as_table()->insert_or_assign(key, value);
            };
            set("name", p.name, old.name); set("mapped_address", p.mapped_address, old.mapped_address);
            set("data_value", p.data_value, old.data_value); set("addend", p.addend, old.addend);
            set("storage", p.storage, old.storage); set("type", p.type, old.type);
            set("relax_externals", p.relax_externals, old.relax_externals);
        });
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        auto values = p;
        if (target == DiffSettingsFile::Shared) {
#define SHARED_PREFERENCE(field, key) values.field = shared_edit_value(configuration, key, p.field, configuration.preferences().field, layer.preferences().field)
            SHARED_PREFERENCE(name, "criteria.name"); SHARED_PREFERENCE(mapped_address, "criteria.mapped_address");
            SHARED_PREFERENCE(data_value, "criteria.data_value"); SHARED_PREFERENCE(addend, "criteria.addend");
            SHARED_PREFERENCE(storage, "criteria.storage"); SHARED_PREFERENCE(type, "criteria.type");
            SHARED_PREFERENCE(relax_externals, "criteria.relax_externals"); SHARED_PREFERENCE(padding, "padding");
#undef SHARED_PREFERENCE
        }
        const auto replacement = with_diff_preferences(layer, values);
        return replace_shared_settings(configuration, replacement);
    }

    auto files = configuration.files();
    auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    const auto& old = configuration.preferences();
    if (!table.contains("criteria")) table.insert("criteria", toml::table{});
    auto* criteria = table["criteria"].as_table();
    const auto set = [&](std::string_view key, bool value, bool before) { if(value!=before) criteria->insert_or_assign(key,value); };
    set("name",p.name,old.name); set("mapped_address",p.mapped_address,old.mapped_address);
    set("data_value",p.data_value,old.data_value); set("addend",p.addend,old.addend);
    set("storage",p.storage,old.storage); set("type",p.type,old.type); set("relax_externals",p.relax_externals,old.relax_externals);
    if (p.padding != old.padding) table.insert_or_assign("padding",p.padding);
    if (criteria->empty()) table.erase("criteria");
    std::ostringstream output; output.exceptions(std::ios::badbit | std::ios::failbit); output << table << '\n';
    files["diff.toml"] = output.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration with_diff_pair(const DiffConfiguration& configuration, std::string_view unit,
    std::string_view target, std::string_view base_symbol, DiffSettingsFile destination)
{
    need(destination == DiffSettingsFile::Shared, "decisions belong in Shared settings");
    atom(unit); atom(target); atom(base_symbol);
    std::vector<DiffPair> pairs(configuration.pairs().begin(), configuration.pairs().end());
    const auto found = std::ranges::find_if(pairs, [&](const auto& pair) { return pair.unit == unit && pair.target == target; });
    if (found != pairs.end()) {
        if (found->base_symbol == base_symbol) return configuration;
        found->base_symbol = base_symbol;
    } else {
        std::set<std::string> used;
        for (const auto& pair : pairs) used.insert(pair.id);
        for (const auto& ignore : configuration.ignored()) used.insert(ignore.id);
        for (const auto& own : configuration.own()) used.insert(own.id);
        for (const auto& mask : configuration.masks()) used.insert(mask.id);
        std::size_t number = 1;
        while (used.contains("pair-" + std::to_string(number))) ++number;
        pairs.push_back({"pair-" + std::to_string(number), std::string(unit), std::string(target), std::string(base_symbol)});
    }
    auto files = configuration.files();
    std::erase_if(files, [](const auto& file) { return family(file.first) == "pairs"; });
    const std::string header = "id,unit,target,base_symbol\n";
    std::size_t part = 0, records = 0;
    std::string bytes = header;
    const auto flush = [&] {
        const auto path = part == 0 ? "diff/pairs.csv" : "diff/pairs-" + std::to_string(part) + ".csv";
        files[path] = bytes; ++part; records = 0; bytes = header;
    };
    for (const auto& pair : pairs) {
        std::string row;
        for (const auto* field : {&pair.id, &pair.unit, &pair.target, &pair.base_symbol}) {
            if (!row.empty()) row += ',';
            row += '"';
            for (char c : *field) { row += c; if (c == '"') row += '"'; }
            row += '"';
        }
        row += '\n';
        need(row.size() <= 4096, "pair row exceeds physical line limit");
        if (records == 4096 || bytes.size() + row.size() > 512 * 1024) flush();
        bytes += row; ++records;
    }
    if (records) flush();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}

namespace
{
DiffConfiguration masks_replacement(const DiffConfiguration& configuration, std::span<const DiffMask> masks)
{
    auto files = configuration.files();
    std::erase_if(files, [](const auto& file) { return family(file.first) == "masks"; });
    const std::string header =
        "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n";
    std::size_t part = 0, records = 0;
    std::string bytes = header;
    const auto flush = [&] {
        files[part == 0 ? "diff/masks.csv" : "diff/masks-" + std::to_string(part) + ".csv"] = bytes;
        ++part;
        records = 0;
        bytes = header;
    };
    for (const auto& mask : masks) {
        validate_diff_mask(mask, configuration.mask_policy());
        const std::array<std::string, 12> fields{mask.id,
                                                 mask.image_sha256,
                                                 mask.unit,
                                                 std::string(diff_mask_location_name(mask.location)),
                                                 mask.symbol,
                                                 std::to_string(mask.offset),
                                                 std::to_string(mask.size),
                                                 std::string(diff_mask_side_name(mask.side)),
                                                 std::string(diff_mask_kind_name(mask.kind)),
                                                 mask.note,
                                                 mask.patch,
                                                 mask.confirmed_large ? "true" : "false"};
        std::string row;
        for (const auto& field : fields) {
            if (!row.empty())
                row += ',';
            row += '"';
            for (char c : field) {
                row += c;
                if (c == '"')
                    row += '"';
            }
            row += '"';
        }
        row += '\n';
        need(row.size() <= 4096, "mask row exceeds physical line limit");
        if (records == 4096 || bytes.size() + row.size() > 512 * 1024)
            flush();
        bytes += row;
        ++records;
    }
    if (records)
        flush();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
} // namespace
DiffConfiguration with_diff_mask(const DiffConfiguration& configuration, DiffMask mask, DiffSettingsFile target)
{
    need(target == DiffSettingsFile::Shared, "decisions belong in Shared settings");
    std::vector<DiffMask> masks(configuration.masks().begin(), configuration.masks().end());
    if (mask.id.empty()) {
        for (const auto& previous : masks) {
            auto value = previous;
            value.id.clear();
            if (value == mask)
                return configuration;
        }
        std::set<StableId> used;
        for (const auto& value : masks)
            used.insert(value.id);
        for (const auto& value : configuration.pairs())
            used.insert(value.id);
        for (const auto& value : configuration.ignored())
            used.insert(value.id);
        for (const auto& value : configuration.own())
            used.insert(value.id);
        std::size_t number = 1;
        while (used.contains("mask-" + std::to_string(number)))
            ++number;
        mask.id = "mask-" + std::to_string(number);
    }
    validate_diff_mask(mask, configuration.mask_policy());
    const auto found = std::ranges::find(masks, mask.id, &DiffMask::id);
    if (found != masks.end()) {
        if (*found == mask)
            return configuration;
        *found = std::move(mask);
    } else
        masks.push_back(std::move(mask));
    return masks_replacement(configuration, masks);
}
DiffConfiguration without_diff_mask(const DiffConfiguration& configuration, std::string_view id, DiffSettingsFile target)
{
    need(target == DiffSettingsFile::Shared, "decisions belong in Shared settings");
    std::vector<DiffMask> masks(configuration.masks().begin(), configuration.masks().end());
    if (!std::erase_if(masks, [&](const auto& mask) { return mask.id == id; }))
        return configuration;
    return masks_replacement(configuration, masks);
}
DiffConfiguration with_diff_mask_policy(const DiffConfiguration& configuration, const DiffMaskPolicy& policy, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        validate_diff_mask_policy(policy);
        return edit_local_table(configuration, [&](toml::table& table) {
            if (!table.contains("masks")) table.insert("masks", toml::table{});
            auto* masks = table["masks"].as_table(); need(masks != nullptr, "masks must be a table");
            if (policy.enabled != configuration.mask_policy().enabled) masks->insert_or_assign("enabled", policy.enabled);
            if (policy.confirmation_bytes != configuration.mask_policy().confirmation_bytes)
                masks->insert_or_assign("confirmation_bytes", static_cast<std::int64_t>(policy.confirmation_bytes));
        });
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        auto values = policy;
        values.enabled = shared_edit_value(configuration, "masks.enabled", policy.enabled, configuration.mask_policy().enabled, layer.mask_policy().enabled);
        values.confirmation_bytes = shared_edit_value(configuration, "masks.confirmation_bytes", policy.confirmation_bytes,
            configuration.mask_policy().confirmation_bytes, layer.mask_policy().confirmation_bytes);
        const auto replacement = with_diff_mask_policy(layer, values);
        return replace_shared_settings(configuration, replacement);
    }

    validate_diff_mask_policy(policy);
    if (configuration.mask_policy() == policy)
        return configuration;
    auto files = configuration.files();
    auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    if (!table.contains("masks"))
        table.insert("masks", toml::table{});
    auto& masks = *table["masks"].as_table();
    masks.insert_or_assign("enabled", policy.enabled);
    masks.insert_or_assign("confirmation_bytes", static_cast<std::int64_t>(policy.confirmation_bytes));
    std::ostringstream formatted;
    formatted.exceptions(std::ios::badbit | std::ios::failbit);
    formatted << table << '\n';
    files["diff.toml"] = formatted.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration with_diff_mask_rules(const DiffConfiguration& configuration, const DiffMaskRules& rules, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        validate_diff_mask_rules(rules);
        return edit_local_table(configuration, [&](toml::table& table) {
            if (!table.contains("masks")) table.insert("masks", toml::table{});
            auto* masks = table["masks"].as_table(); need(masks != nullptr, "masks must be a table");
            if (!masks->contains("rules")) masks->insert("rules", toml::table{});
            auto* values = masks->get_as<toml::table>("rules");
            need(values != nullptr, "mask rules must be a table");
            toml::array acknowledged;
            for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
                const auto name = diff_mask_rule_name(static_cast<DiffMaskRule>(i));
                if (rules.enabled[i] != configuration.mask_rules().enabled[i]) values->insert_or_assign(name, rules.enabled[i]);
                if (rules.confirmed_large[i]) acknowledged.push_back(name);
            }
            if (rules.confirmed_large != configuration.mask_rules().confirmed_large)
                values->insert_or_assign("confirmed_large", std::move(acknowledged));
        });
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        auto values = rules;
        for (std::size_t i = 0; i < diff_mask_rule_count; ++i)
            values.enabled[i] = shared_edit_value(configuration, "masks.rules." + std::string(diff_mask_rule_name(static_cast<DiffMaskRule>(i))),
                rules.enabled[i], configuration.mask_rules().enabled[i], layer.mask_rules().enabled[i]);
        values.confirmed_large = shared_edit_value(configuration, "masks.rules.confirmed_large", rules.confirmed_large,
            configuration.mask_rules().confirmed_large, layer.mask_rules().confirmed_large);
        const auto replacement = with_diff_mask_rules(layer, values);
        return replace_shared_settings(configuration, replacement);
    }

    validate_diff_mask_rules(rules);
    if (configuration.mask_rules() == rules)
        return configuration;
    auto files = configuration.files();
    auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    if (!table.contains("masks"))
        table.insert("masks", toml::table{});
    toml::table values;
    toml::array acknowledged;
    for (std::size_t i = 0; i < diff_mask_rule_count; ++i) {
        const auto name = diff_mask_rule_name(static_cast<DiffMaskRule>(i));
        values.insert(name, rules.enabled[i]);
        if (rules.confirmed_large[i])
            acknowledged.push_back(name);
    }
    values.insert("confirmed_large", std::move(acknowledged));
    table["masks"].as_table()->insert_or_assign("rules", std::move(values));
    std::ostringstream formatted;
    formatted.exceptions(std::ios::badbit | std::ios::failbit);
    formatted << table << '\n';
    files["diff.toml"] = formatted.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration with_diff_linked_paths(const DiffConfiguration& configuration, const DiffLinkedSettings& linked, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        if (linked == configuration.linked()) return configuration;
        return edit_local_table(configuration, [&](toml::table& table) {
            const auto set = [&](std::string_view key, const std::string& value, const std::string& before) {
                if (value == before) return;
                if (!table.contains("linked")) table.insert("linked", toml::table{});
                auto* paths = table["linked"].as_table();
                need(paths != nullptr, "invalid linked table");
                if (value.empty()) paths->erase(key);
                else paths->insert_or_assign(key, local_path_for_write(value, "linked." + std::string(key)));
            };
            const auto& old = configuration.linked();
            set("image_path", linked.image_path, old.image_path); set("map_path", linked.map_path, old.map_path);
            set("inputs_path", linked.inputs_path, old.inputs_path);
            set("resource_inputs_path", linked.resource_inputs_path, old.resource_inputs_path);
        });
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        auto values = linked;
#define SHARED_LINKED(field) values.field = shared_edit_value(configuration, "linked." #field, linked.field, configuration.linked().field, layer.linked().field)
        SHARED_LINKED(image_path); SHARED_LINKED(map_path); SHARED_LINKED(inputs_path); SHARED_LINKED(resource_inputs_path);
#undef SHARED_LINKED
        const auto replacement = with_diff_linked_paths(layer, values);
        return replace_shared_settings(configuration, replacement);
    }

    if (configuration.linked() == linked)
        return configuration;
    toml::table paths;
    for (const auto& [name, value] : {std::pair{"image_path", &linked.image_path},
                                      {"map_path", &linked.map_path},
                                      {"inputs_path", &linked.inputs_path},
                                      {"resource_inputs_path", &linked.resource_inputs_path}}) {
        if (value->empty())
            continue;
        atom(*value);
        validate_metadata_text(*value);
        shared_path_for_write(*value, "linked." + std::string(name));
        paths.insert(name, *value);
    }
    auto files = configuration.files();
    auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    if (paths.empty())
        table.erase("linked");
    else
        table.insert_or_assign("linked", std::move(paths));
    std::ostringstream formatted;
    formatted.exceptions(std::ios::badbit | std::ios::failbit);
    formatted << table << '\n';
    files["diff.toml"] = formatted.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
void validate_diff_build_command(const DiffBuildCommand& command)
{
    atom(command.program); atom(command.directory);
    validate_metadata_text(command.program); validate_metadata_text(command.directory);
    (void)settings_path(command.program, DiffSettingsFile::ThisMachine); (void)settings_path(command.directory, DiffSettingsFile::ThisMachine);
    need(command.arguments.size() <= 4096, "too many build arguments");
    std::size_t bytes = command.program.size() + command.directory.size();
    need(bytes <= 16 * 1024, "build command exceeds 16 KiB");
    for (const auto& arg : command.arguments) {
        need(arg.size() <= 4096, "build argument exceeds 4 KiB");
        validate_metadata_text(arg);
        for (const unsigned char c : arg) need(c >= 32 && c != 127, "control character in build argument");
        need(bytes <= 16 * 1024 && arg.size() <= 16 * 1024 - bytes, "build command exceeds 16 KiB");
        bytes += arg.size();
        for (std::size_t i = 0; i < arg.size();) {
            if ((arg[i] == '{' || arg[i] == '}') && i + 1 < arg.size() && arg[i + 1] == arg[i]) { i += 2; continue; }
            if (arg[i] == '{') {
                const auto close = arg.find('}', i + 1);
                need(close != arg.npos, "unterminated build placeholder");
                const auto name = std::string_view(arg).substr(i + 1, close - i - 1);
                need(name == "object_id" || name == "object_name" || name == "unit" || name == "unit_name" ||
                         name == "object" || name == "source", "unknown build placeholder");
                i = close + 1;
            } else {
                need(arg[i] != '}', "unescaped closing build brace");
                ++i;
            }
        }
    }
}
DiffConfiguration with_diff_build_paths(const DiffConfiguration& configuration, const DiffBuildPaths& paths, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        need(!paths.unit.empty() || (paths.object_path.empty() && paths.source_path.empty()), "unit paths need a unit ID");
        const auto found = configuration.units().find(paths.unit);
        const DiffUnitSettings empty;
        const auto& old = found == configuration.units().end() ? empty : found->second;
        const bool unit_changed = !paths.unit.empty() && (paths.object_path != old.object_path || paths.source_path != old.source_path);
        if (paths.source_root == configuration.source_root() && paths.rebuilt_root == configuration.rebuilt_root() && !unit_changed)
            return configuration;
        return edit_local_table(configuration, [&](toml::table& table) {
            const auto set = [&](toml::table& into, std::string_view key, const std::string& value, const std::string& before, std::string prefix = {}) {
                if (value == before) return;
                if (value.empty()) into.erase(key); else into.insert_or_assign(key, local_path_for_write(value, prefix + std::string(key)));
            };
            set(table, "source_root", paths.source_root, configuration.source_root());
            set(table, "rebuilt_root", paths.rebuilt_root, configuration.rebuilt_root());
            if (unit_changed) {
                atom(paths.unit);
                if (!table.contains("units")) table.insert("units", toml::table{});
                auto* units = table["units"].as_table();
                need(units != nullptr, "invalid units table");
                if (!units->contains(paths.unit)) units->insert(paths.unit, toml::table{});
                auto* unit = units->get_as<toml::table>(paths.unit);
                need(unit != nullptr, "unit must be a table");
                set(*unit, "object_path", paths.object_path, old.object_path, "units." + paths.unit + ".");
                set(*unit, "source_path", paths.source_path, old.source_path, "units." + paths.unit + ".");
            }
        });
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        auto values = paths;
        values.source_root = shared_edit_value(configuration, "source_root", paths.source_root, configuration.source_root(), layer.source_root());
        values.rebuilt_root = shared_edit_value(configuration, "rebuilt_root", paths.rebuilt_root, configuration.rebuilt_root(), layer.rebuilt_root());
        const auto current = configuration.units().find(paths.unit), shared = layer.units().find(paths.unit);
        const DiffUnitSettings defaults;
        const auto& effective = current == configuration.units().end() ? defaults : current->second;
        const auto& before = shared == layer.units().end() ? defaults : shared->second;
        values.object_path = shared_edit_value(configuration, "units." + paths.unit + ".object_path", paths.object_path, effective.object_path, before.object_path);
        values.source_path = shared_edit_value(configuration, "units." + paths.unit + ".source_path", paths.source_path, effective.source_path, before.source_path);
        const auto replacement = with_diff_build_paths(layer, values);
        return replace_shared_settings(configuration, replacement);
    }

    need(!paths.unit.empty() || (paths.object_path.empty() && paths.source_path.empty()), "unit paths need a unit ID");
    const auto old = configuration.units().find(paths.unit);
    const std::string old_object = old == configuration.units().end() ? std::string{} : old->second.object_path;
    const std::string old_source = old == configuration.units().end() ? std::string{} : old->second.source_path;
    if (paths.source_root == configuration.source_root() && paths.rebuilt_root == configuration.rebuilt_root()
        && (paths.unit.empty() || (paths.object_path == old_object && paths.source_path == old_source))) return configuration;
    const auto validate_changed = [&](const std::string& value, const std::string& before, const std::string& key) {
        if (value != before && !value.empty()) shared_path_for_write(value, key);
    };
    validate_changed(paths.source_root, configuration.source_root(), "source_root");
    validate_changed(paths.rebuilt_root, configuration.rebuilt_root(), "rebuilt_root");
    validate_changed(paths.object_path, old_object, "units." + paths.unit + ".object_path");
    validate_changed(paths.source_path, old_source, "units." + paths.unit + ".source_path");
    auto files = configuration.files(); auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    const auto set = [](toml::table& destination, std::string_view key, const std::string& value) {
        if (value.empty()) destination.erase(key); else destination.insert_or_assign(key, value);
    };
    set(table, "source_root", paths.source_root); set(table, "rebuilt_root", paths.rebuilt_root);
    if (!paths.unit.empty()) {
        atom(paths.unit);
        if (!table.contains("units")) table.insert("units", toml::table{});
        auto* units = table["units"].as_table();
        if (!units->contains(paths.unit)) units->insert(paths.unit, toml::table{});
        auto* unit = units->get_as<toml::table>(paths.unit);
        set(*unit, "object_path", paths.object_path); set(*unit, "source_path", paths.source_path);
        if (unit->empty()) units->erase(paths.unit);
        if (units->empty()) table.erase("units");
    }
    std::ostringstream output; output.exceptions(std::ios::badbit | std::ios::failbit); output << table << '\n';
    files["diff.toml"] = output.str(); return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration with_diff_unit_complete(const DiffConfiguration& configuration, const StableId& unit, bool complete, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        atom(unit);
        auto table = local_table_for_edit(configuration.local_text());
        if (!table.contains("schema_version")) table.insert("schema_version", 1);
        if (!table.contains("units")) table.insert("units", toml::table{});
        auto* units = table["units"].as_table();
        need(units != nullptr, "invalid units table");
        if (!units->contains(unit)) units->insert(unit, toml::table{});
        auto* entry = units->get_as<toml::table>(unit);
        need(entry != nullptr, "unit must be a table");
        entry->insert_or_assign("complete", complete);
        return parse_diff_configuration(configuration.files(), preserve_settings(configuration.local_text(), settings_style(formatted(table), configuration.local_text())), nullptr, &configuration, true);
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        const auto current = configuration.units().find(unit), shared = layer.units().find(unit);
        const auto value = shared_edit_value(configuration, "units." + unit + ".complete", complete,
            current != configuration.units().end() && current->second.complete, shared != layer.units().end() && shared->second.complete);
        const auto replacement = with_diff_unit_complete(layer, unit, value);
        return replace_shared_settings(configuration, replacement);
    }

    need(!unit.empty(), "marking a unit complete needs a unit ID");
    atom(unit);
    const auto old = configuration.units().find(unit);
    if ((old != configuration.units().end() && old->second.complete) == complete) return configuration;
    auto files = configuration.files(); auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    if (!table.contains("units")) table.insert("units", toml::table{});
    auto* units = table["units"].as_table();
    if (!units->contains(unit)) units->insert(unit, toml::table{});
    auto* entry = units->get_as<toml::table>(unit);
    if (complete) entry->insert_or_assign("complete", true); else entry->erase("complete");
    if (entry->empty()) units->erase(unit);
    if (units->empty()) table.erase("units");
    std::ostringstream output; output.exceptions(std::ios::badbit | std::ios::failbit); output << table << '\n';
    files["diff.toml"] = output.str(); return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration with_diff_build_command(const DiffConfiguration& configuration, std::string_view scope,
    const DiffBuildCommand& command, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        need(scope == "all" || scope == "unit", "invalid build command scope");
        const auto prefix = "build." + std::string(scope) + ".";
        const auto program = local_path_for_write(command.program, prefix + "program");
        const auto directory = local_path_for_write(command.directory, prefix + "directory");
        validate_diff_build_command(command);
        return edit_local_table(configuration, [&](toml::table& table) {
            if (!table["build"].is_table()) table.insert_or_assign("build", toml::table{});
            toml::array arguments;
            for (const auto& arg : command.arguments) arguments.push_back(arg);
            table["build"].as_table()->insert_or_assign(scope,
                toml::table{{"program", program}, {"directory", directory}, {"arguments", std::move(arguments)}});
        });
    }
    if (target == DiffSettingsFile::Shared && configuration.origin("build." + std::string(scope)) == DiffSettingsFile::ThisMachine) {
        const auto found = configuration.build_commands().find(std::string(scope));
        need(found != configuration.build_commands().end() && found->second == command,
            "This command is set in This machine. Change it in .local/diff.toml or remove it there before editing Shared.");
        return configuration;
    }
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        const auto replacement = with_diff_build_command(layer, scope, command);
        return replace_shared_settings(configuration, replacement);
    }

    need(scope == "all" || scope == "unit", "invalid build command scope");
    for (const auto& [key, value] : {std::pair{"program", &command.program}, {"directory", &command.directory}}) {
        try { (void)settings_path(*value, DiffSettingsFile::Shared); }
        catch (const ValidationError& error) { throw ValidationError("diff.toml: build." + std::string(scope) + "." + key + ": " + error.what()); }
    }
    validate_diff_build_command(command);
    const auto existing = configuration.build_commands().find(std::string(scope));
    if (existing != configuration.build_commands().end() && existing->second == command) return configuration;
    auto files = configuration.files();
    auto table = files.contains("diff.toml") ? settings_for_edit(files.at("diff.toml")) : toml::table{};
    if (!table.contains("schema_version")) table.insert("schema_version", 1);
    if (!table["build"].is_table()) table.insert_or_assign("build", toml::table{});
    toml::array arguments;
    for (const auto& arg : command.arguments) arguments.push_back(arg);
    table["build"].as_table()->insert_or_assign(scope,
        toml::table{{"program", command.program}, {"directory", command.directory}, {"arguments", std::move(arguments)}});
    std::ostringstream output; output.exceptions(std::ios::badbit | std::ios::failbit);
    output << table << '\n'; files["diff.toml"] = output.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffConfiguration without_diff_build_command(const DiffConfiguration& configuration, std::string_view scope, DiffSettingsFile target)
{
    if (target == DiffSettingsFile::ThisMachine) {
        need(scope == "all" || scope == "unit", "invalid build command scope");
        return edit_local_table(configuration, [&](toml::table& table) {
            if (auto* build = table["build"].as_table()) {
                build->erase(scope);
                if (build->empty()) table.erase("build");
            }
        });
    }
    need(target != DiffSettingsFile::Shared || configuration.origin("build." + std::string(scope)) != DiffSettingsFile::ThisMachine,
        "This command is set in This machine. Change it in .local/diff.toml or remove it there before editing Shared.");
    if (!configuration.local_text().empty()) {
        const auto layer = shared_settings_layer(configuration);
        const auto replacement = without_diff_build_command(layer, scope);
        return replace_shared_settings(configuration, replacement);
    }

    need(scope == "all" || scope == "unit", "invalid build command scope");
    auto files = configuration.files();
    const auto found = files.find("diff.toml");
    if (found == files.end()) return configuration;
    auto table = settings_for_edit(found->second);
    auto* build = table["build"].as_table();
    if (!build || !build->contains(scope)) return configuration;
    build->erase(scope);
    if (build->empty()) table.erase("build");
    std::ostringstream output; output.exceptions(std::ios::badbit | std::ios::failbit);
    output << table << '\n'; files["diff.toml"] = output.str();
    return parse_diff_configuration(styled_files(std::move(files), configuration), configuration.local_text(), nullptr, &configuration, true);
}
DiffSettingsFile diff_build_setup_file(const DiffConfiguration& configuration)
{
    // origin() reports This machine for all three keys when that file sets a command.
    if (configuration.origin("build.command") == DiffSettingsFile::ThisMachine) return DiffSettingsFile::ThisMachine;
    if (!configuration.command().empty() || !configuration.object_command().empty()) return DiffSettingsFile::Shared;
    return DiffSettingsFile::ThisMachine;
}
DiffConfiguration with_diff_build_setup(const DiffConfiguration& configuration, const DiffBuildSetup& setup,
                                        DiffSettingsFile target)
{
    const auto line = [](const std::string& name, const std::string& value) {
        need(value.size() <= 32000, name + " is longer than 32,000 bytes");
        for (unsigned char c : value) need(c >= 32 && c != 127, name + " has a control character");
    };
    line("build.object_command", setup.object_command);
    line("build.command", setup.command);
    for (const auto& [key, command] : setup.unit_commands) {
        atom(key);
        line("units." + key + ".build_command", command);
    }
    need(!setup.timeout_minutes || (*setup.timeout_minutes >= 1 && *setup.timeout_minutes <= 1440),
         "build.timeout_minutes must be a whole number from 1 to 1440");
    if (setup.environment)
        need((setup.environment->toolchain == "msvc6" || setup.environment->toolchain == "msvc5") &&
                 !setup.environment->root.empty(),
             "build.environment needs the msvc6 or msvc5 toolchain and an install root");
    const bool shared = target == DiffSettingsFile::Shared;
    // values: write this file's values. Otherwise only remove what would hide the other file's values.
    const auto edit = [&](toml::table& table, bool values) {
        if (values && !table["build"].is_table()) table.insert_or_assign("build", toml::table{});
        if (table.contains("build")) {
            auto* build = table["build"].as_table();
            need(build != nullptr, "build must be a table");
            for (const auto key : {"run_in", "command", "object_command", "timeout_minutes", "all", "unit"})
                build->erase(key);
            if (values) {
                if (!setup.run_in.empty()) build->insert("run_in", setup.run_in);
                if (!setup.object_command.empty()) build->insert("object_command", setup.object_command);
                if (!setup.command.empty()) build->insert("command", setup.command);
                if (setup.timeout_minutes) build->insert("timeout_minutes", static_cast<std::int64_t>(*setup.timeout_minutes));
            }
        }
        if (setup.unit_commands.empty()) return;
        if (values && !table["units"].is_table()) table.insert_or_assign("units", toml::table{});
        auto* units = table["units"].as_table();
        if (!units) return;
        for (const auto& [key, command] : setup.unit_commands) {
            if (values && !command.empty() && !units->contains(key)) units->insert(key, toml::table{});
            auto* entry = units->get_as<toml::table>(key);
            if (!entry) {
                need(!units->contains(key), "units." + key + " must be a table");
                continue;
            }
            entry->erase("build_command");
            if (values && !command.empty()) entry->insert("build_command", command);
        }
    };
    const auto finish = [](toml::table& table) {
        prune_empty_settings(table);
        if (!table.empty() && !table.contains("schema_version")) table.insert("schema_version", 1);
    };
    auto local = local_table_for_edit(configuration.local_text());
    edit(local, !shared);
    if (auto* build = local["build"].as_table()) build->erase("environment");
    if (setup.environment) {
        if (!local["build"].is_table()) local.insert_or_assign("build", toml::table{});
        local["build"].as_table()->insert("environment",
            toml::table{{"toolchain", setup.environment->toolchain}, {"root", setup.environment->root}});
    }
    finish(local);
    const auto& local_before = configuration.local_text();
    const auto local_after = local_replacement(preserve_settings(local_before, settings_style(formatted(local), local_before)));
    auto files = configuration.files();
    if (shared) {
        const auto found = files.find("diff.toml");
        const std::string before = found == files.end() ? std::string{} : found->second;
        auto table = before.empty() ? toml::table{} : settings_for_edit(before);
        edit(table, true);
        finish(table);
        files["diff.toml"] = preserve_settings(before, settings_style(formatted(table), before));
    }
    auto result = parse_diff_configuration(files, local_after, nullptr, &configuration, true);
    // A save that another setting would hide or refuse changes nothing.
    const auto normalized = [&](const std::string& value) { return value.empty() ? value : settings_path(value, target); };
    bool applied = result.run_in() == normalized(setup.run_in) && result.object_command() == setup.object_command &&
                   result.command() == setup.command && result.build_timeout_minutes() == setup.timeout_minutes;
    if (setup.environment) {
        auto expected = *setup.environment;
        expected.root = settings_path(expected.root, DiffSettingsFile::ThisMachine);
        applied = applied && result.build_environment() == std::optional(expected);
    } else
        applied = applied && !result.build_environment();
    if (!applied) {
        std::string message = "Cannot save the build settings as the values in use. No settings were changed.";
        for (const auto& problem : result.problems())
            if (problem.message.find("build") != std::string::npos || problem.code == DiffSettingsProblemCode::MalformedToml) {
                message += " " + problem.file + ", line " + std::to_string(problem.line) + ": " + problem.message;
                break;
            }
        throw ValidationError(message);
    }
    return result;
}
bool same_diff_build_settings(const DiffConfiguration& a, const DiffConfiguration& b)
{
    const auto shared = [](const DiffConfiguration &c) -> std::string_view {
        const auto found = c.files().find("diff.toml");
        return found == c.files().end() ? std::string_view{} : found->second;
    };
    const auto same_source = [](std::string_view left, std::string_view right) {
        if (left == right)
            return true;
        try
        {
            const auto build_table = [](std::string_view source) {
                auto table = detail::settings_source_table(source);
                detail::canonical_settings(table);
                toml::table selected;
                if (const auto *node = table.get("build"))
                    selected.insert("build", *node);
                // This object only commands sit in each object's entry.
                toml::table overrides;
                if (const auto *units = table["units"].as_table())
                    for (const auto &entry : *units)
                        if (const auto *fields = entry.second.as_table())
                            if (const auto *command = fields->get("build_command"))
                                overrides.insert(entry.first, *command);
                if (!overrides.empty())
                    selected.insert("unit_build_commands", std::move(overrides));
                return selected;
            };
            return build_table(left) == build_table(right);
        }
        catch (const toml::parse_error &)
        {
            return false;
        }
        catch (const ValidationError &)
        {
            return false;
        }
    };
    if (!same_source(shared(a), shared(b)) || !same_source(a.local_text(), b.local_text()))
        return false;
    const auto unit_commands = [](const DiffConfiguration &c) {
        std::map<std::string, std::string> result;
        for (const auto &[id, unit] : c.units())
            if (!unit.build_command.empty())
                result.emplace(id, unit.build_command);
        return result;
    };
    return a.command() == b.command() && a.run_in() == b.run_in() && a.build_commands() == b.build_commands()
        && a.object_command() == b.object_command() && a.build_timeout_minutes() == b.build_timeout_minutes()
        && a.build_environment() == b.build_environment() && unit_commands(a) == unit_commands(b)
        && ((a.build_commands().empty() && a.command().empty()) || a.source_root() == b.source_root());
}
DiffConfiguration with_diff_preferences(const DiffConfiguration& c, const DiffPreferences& p) { return with_diff_preferences(c, p, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_pair(const DiffConfiguration& c, std::string_view u, std::string_view t, std::string_view b) { return with_diff_pair(c, u, t, b, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_build_paths(const DiffConfiguration& c, const DiffBuildPaths& p) { return with_diff_build_paths(c, p, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_linked_paths(const DiffConfiguration& c, const DiffLinkedSettings& p) { return with_diff_linked_paths(c, p, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_unit_complete(const DiffConfiguration& c, const StableId& u, bool complete) { return with_diff_unit_complete(c, u, complete, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_build_command(const DiffConfiguration& c, std::string_view scope, const DiffBuildCommand& command) { return with_diff_build_command(c, scope, command, DiffSettingsFile::Shared); }
DiffConfiguration without_diff_build_command(const DiffConfiguration& c, std::string_view scope) { return without_diff_build_command(c, scope, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_mask(const DiffConfiguration& c, DiffMask mask) { return with_diff_mask(c, std::move(mask), DiffSettingsFile::Shared); }
DiffConfiguration without_diff_mask(const DiffConfiguration& c, std::string_view id) { return without_diff_mask(c, id, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_mask_policy(const DiffConfiguration& c, const DiffMaskPolicy& p) { return with_diff_mask_policy(c, p, DiffSettingsFile::Shared); }
DiffConfiguration with_diff_mask_rules(const DiffConfiguration& c, const DiffMaskRules& p) { return with_diff_mask_rules(c, p, DiffSettingsFile::Shared); }

namespace {
std::string own_csv_row(std::span<const std::string> fields)
{
    std::string row;
    for(const auto& field:fields) {
        if(!row.empty()) row+=',';
        row+='"'; for(char c:field) {row+=c;if(c=='"')row+='"';} row+='"';
    }
    row+='\n'; return row;
}
DiffConfiguration write_own(const DiffConfiguration& config, std::span<const DiffOwn> marks)
{
    auto files=config.files();
    std::erase_if(files,[](const auto& file){return family(file.first)=="own";});
    const std::string header="id,object,symbol,note\n";
    std::string bytes=header;std::size_t part=0,records=0;
    const auto flush=[&]{files[part ? "diff/own-"+std::to_string(part)+".csv" : "diff/own.csv"]=bytes;++part;records=0;bytes=header;};
    for(const auto& mark:marks) {
        const auto row=own_csv_row(std::array{mark.id,mark.object,mark.symbol,mark.note});
        need(row.size()<=4096,"own row exceeds physical line limit");
        if(records==4096 || bytes.size()+row.size()>512*1024)flush();
        bytes+=row;++records;
    }
    if(records)flush();
    return parse_diff_configuration(files,config.local_text(),nullptr,&config,true);
}
}
DiffConfiguration with_diff_own(const DiffConfiguration& config,std::string_view object,std::string_view symbol,std::string_view note)
{
    atom(object);atom(symbol);
    need(object.starts_with("object:") && object.size()>7,"own mark needs an object key");
    std::vector<DiffOwn> marks(config.own().begin(),config.own().end());
    auto found=std::ranges::find_if(marks,[&](const auto& mark){return mark.object==object && mark.symbol==symbol;});
    if(found!=marks.end()) {if(found->note==note)return config;found->note=note;}
    else {
        std::set<std::string> used;
        for(const auto& p:config.pairs())used.insert(p.id);
        for(const auto& p:config.ignored())used.insert(p.id);
        for(const auto& p:config.masks())used.insert(p.id);
        for(const auto& p:marks)used.insert(p.id);
        std::size_t n=1;while(used.contains("own-"+std::to_string(n)))++n;
        marks.push_back({"own-"+std::to_string(n),std::string(object),std::string(symbol),std::string(note)});
    }
    return write_own(config,marks);
}
DiffConfiguration without_diff_own(const DiffConfiguration& config,std::string_view object,std::string_view symbol)
{
    std::vector<DiffOwn> marks(config.own().begin(),config.own().end());
    std::erase_if(marks,[&](const auto& mark){return mark.object==object && mark.symbol==symbol;});
    return marks.size()==config.own().size()?config:write_own(config,marks);
}
DiffConfiguration rekey_object_decisions(const DiffConfiguration& config,std::string_view old_key,std::string_view new_key)
{
    atom(old_key);atom(new_key);
    need(old_key.starts_with("object:") && new_key.starts_with("object:"),"rekey needs exact object keys");
    auto files=config.files();bool changed=false;
    for(auto& [path,bytes]:files) {
        if(family(path)=="configuration")continue;
        auto rows=parse_csv(bytes);bool edited=false;
        for(std::size_t col=0;col<rows.front().size();++col)if(rows.front()[col]=="object" || rows.front()[col]=="unit")
            for(std::size_t n=1;n<rows.size();++n)if(rows[n][col]==old_key){rows[n][col]=new_key;edited=true;}
        if(edited){bytes.clear();for(const auto& row:rows)bytes+=own_csv_row(row);changed=true;}
    }
    return changed?parse_diff_configuration(files,config.local_text(),nullptr,&config,true):config;
}

DiffConfiguration rekey_reviewed_decisions(const DiffConfiguration& config,
                                           const std::map<StableId, StableId>& units)
{
    if (units.empty())
        return config;
    auto files = config.files();
    bool changed = false;
    for (auto& [path, bytes] : files) {
        if (family(path) != "pairs" && family(path) != "masks")
            continue;
        auto rows = parse_csv(bytes);
        const auto id = std::ranges::find(rows.front(), "id") - rows.front().begin();
        const auto unit = std::ranges::find(rows.front(), "unit") - rows.front().begin();
        bool edited = false;
        for (std::size_t n = 1; n < rows.size(); ++n) {
            const auto match = units.find(rows[n][id]);
            if (match != units.end() && rows[n][unit] != match->second) {
                rows[n][unit] = match->second;
                edited = true;
            }
        }
        if (edited) {
            bytes.clear();
            for (const auto& row : rows)
                bytes += own_csv_row(row);
            changed = true;
        }
    }
    return changed ? parse_diff_configuration(files, config.local_text(), nullptr, &config, true) : config;
}

} // namespace diffzilla
