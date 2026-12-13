#include "build_setup.hpp"
#include "simple_run_in.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace diffzilla::build
{
namespace
{
namespace fs = std::filesystem;
fs::path from_utf8(std::string_view value)
{
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
std::string utf8(const fs::path& value)
{
    const auto bytes = value.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
std::string generic_utf8(const fs::path& value)
{
    const auto bytes = value.generic_u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }
bool same_text_ignoring_case(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return lower(x) == lower(y); });
}
// Windows file names compare without case. Other systems compare them exactly.
bool same_path(const fs::path& a, const fs::path& b)
{
#ifdef _WIN32
    return same_text_ignoring_case(generic_utf8(a.lexically_normal()), generic_utf8(b.lexically_normal()));
#else
    return a.lexically_normal() == b.lexically_normal();
#endif
}
std::string hex_sha256(std::string_view value)
{
    detail::Sha256 hash;
    hash.update(value);
    return hash.finish();
}
BuildCommandSource file_source(const DiffConfiguration& configuration, const std::string& key)
{
    return configuration.origin(key) == DiffSettingsFile::ThisMachine ? BuildCommandSource::ThisMachine
                                                                       : BuildCommandSource::Shared;
}
// The [units] key that sets this object's build_command, or the object ID when none does.
std::string unit_command_key(const DiffConfiguration& configuration, const SharedBuildUnit& object)
{
    std::vector<std::string> keys{object.settings_key, object.id};
    if (!object.object_path.empty())
        keys.push_back(object_settings_path_key(object.object_path));
    for (const auto& key : keys)
        if (!key.empty())
            if (const auto found = configuration.units().find(key);
                found != configuration.units().end() && !found->second.build_command.empty())
                return key;
    return object.settings_key.empty() ? object.id : object.settings_key;
}
constexpr std::string_view cmd_syntax = "\"%!^&|<>";
std::string_view cmd_meaning(char c)
{
    switch (c) {
    case '&': return "treats as a command separator";
    case '|': return "treats as a pipe";
    case '<':
    case '>': return "treats as a redirection";
    case '^': return "treats as an escape character";
    case '%': return "treats as the start of a variable";
    case '!': return "treats as the start of a variable when delayed expansion is on";
    default: return "treats as the start or end of quoted text";
    }
}
std::string_view placeholder_subject(std::string_view name)
{
    if (name == "{object_id}") return "object ID";
    if (name == "{object_name}") return "name";
    if (name == "{object}" || name == "{object_rel}") return "object path";
    return "source path";
}
std::string double_trailing_backslashes(std::string value)
{
    std::size_t count = 0;
    while (count < value.size() && value[value.size() - 1 - count] == '\\')
        ++count;
    value.append(count, '\\');
    return value;
}
// A word of a command line, quoted so a program reads it back as one argument.
std::string command_word(const std::string& word)
{
    for (const unsigned char c : word)
        if (c < 32 || c == 127 || c == '"' || c == '%' || c == '!')
            throw std::invalid_argument(
                "\"" + word.substr(0, 256) + "\" has " +
                (c < 32 || c == 127 ? std::string("a control character") : "'" + std::string(1, static_cast<char>(c)) + "'") +
                ", which a cmd.exe line cannot carry safely.");
    if (!word.empty() && word.find_first_of(" \t&|<>^()") == std::string::npos)
        return word;
    return "\"" + double_trailing_backslashes(word) + "\"";
}
std::string escape_braces(std::string_view value)
{
    std::string result;
    for (const char c : value) {
        result += c;
        if (c == '{' || c == '}')
            result += c;
    }
    return result;
}
// A folder for Run in: relative to the project folder when it can be, with forward slashes.
std::string run_in_text(const fs::path& folder, const fs::path& project_root)
{
    if (folder.is_absolute() && project_root.is_absolute() && same_path(folder.root_name(), project_root.root_name())) {
        const auto relative = folder.lexically_normal().lexically_relative(project_root.lexically_normal());
        if (!relative.empty())
            return relative == "." ? std::string{} : generic_utf8(relative);
    }
    const auto normal = folder.lexically_normal();
    return normal == "." ? std::string{} : generic_utf8(normal);
}
struct Record {
    std::string authority, slot, run_in, text;
    std::uint64_t sequence = 0;
};
std::string encode_record(const Record& record)
{
    std::string result = "build-approval-v2";
    for (const auto* field : {&record.authority, &record.slot, &record.run_in, &record.text})
        result += ";" + std::to_string(field->size()) + ":" + *field;
    return result + ";" + std::to_string(record.sequence);
}
std::optional<Record> decode_record(std::string_view value)
{
    constexpr std::string_view prefix = "build-approval-v2";
    if (!value.starts_with(prefix))
        return {};
    value.remove_prefix(prefix.size());
    Record record;
    for (auto* field : {&record.authority, &record.slot, &record.run_in, &record.text}) {
        if (value.empty() || value.front() != ';')
            return {};
        value.remove_prefix(1);
        std::size_t size = 0;
        const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), size);
        if (error != std::errc{} || end == value.data() + value.size() || *end != ':')
            return {};
        value.remove_prefix(static_cast<std::size_t>(end - value.data()) + 1);
        if (size > value.size())
            return {};
        *field = std::string(value.substr(0, size));
        value.remove_prefix(size);
    }
    if (value.empty() || value.front() != ';')
        return {};
    value.remove_prefix(1);
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), record.sequence);
    if (error != std::errc{} || end != value.data() + value.size())
        return {};
    return record;
}
} // namespace

// --- Which command ---

BuildCommands build_commands(const DiffConfiguration& configuration, const SharedBuildUnit* object)
{
    BuildCommands result;
    if (!configuration.object_command().empty())
        result.one_object = BuildCommandText{configuration.object_command(), file_source(configuration, "build.object_command")};
    if (!configuration.command().empty())
        result.everything = BuildCommandText{configuration.command(), file_source(configuration, "build.command")};
    result.run_in = configuration.run_in();
    result.run_in_source = file_source(configuration, "build.run_in");
    if (object) {
        result.object_only_key = unit_command_key(configuration, *object);
        const auto settings = command_detail::configured_build_unit_settings(configuration, *object);
        if (settings && !settings->build_command.empty())
            result.object_only = BuildCommandText{
                settings->build_command,
                file_source(configuration, "units." + result.object_only_key + ".build_command")};
    }
    return result;
}
std::string_view build_command_slot_label(BuildCommandSlot slot)
{
    switch (slot) {
    case BuildCommandSlot::ObjectOnly: return "This object only";
    case BuildCommandSlot::OneObject: return "Build one object";
    default: return "Build everything";
    }
}
BuildCommandChoice select_build_command(const BuildCommands& commands, bool object_open, BuildAction action)
{
    BuildCommandChoice result;
    if (action == BuildAction::OpenObject && object_open) {
        if (commands.object_only)
            result.selected = SelectedBuildCommand{BuildCommandSlot::ObjectOnly, *commands.object_only,
                                                   "unit:" + commands.object_only_key, true};
        else if (commands.one_object)
            result.selected = SelectedBuildCommand{BuildCommandSlot::OneObject, *commands.one_object, "object_command", true};
        else if (commands.everything)
            result.selected = SelectedBuildCommand{BuildCommandSlot::Everything, *commands.everything, "command", true};
        else
            result.problem = "No build command is set. Open Set up… and enter Build one object or Build everything.";
        return result;
    }
    if (commands.everything)
        result.selected = SelectedBuildCommand{BuildCommandSlot::Everything, *commands.everything, "command", false};
    else if (action == BuildAction::OpenObject && commands.one_object)
        result.problem = "No object is open. Open one to build it, or enter Build everything in Set up….";
    else
        result.problem = "Build everything is not set. Open Set up… to enter it.";
    return result;
}

// --- Placeholders ---

std::string build_object_label(const SharedBuildUnit& object, const DiffConfiguration& configuration)
{
    try {
        const auto unit = command_detail::effective_build_unit(configuration, object);
        if (!unit.object_path.empty())
            if (const auto name = from_utf8(unit.object_path).filename(); !name.empty())
                return utf8(name);
    } catch (const std::exception&) {
    }
    return object.name.empty() ? object.id : object.name;
}
std::vector<PlaceholderValue> placeholder_values(const DiffConfiguration& configuration, const fs::path& project_root,
                                                 const SharedBuildUnit* object)
{
    std::vector<PlaceholderValue> result{{"{object_id}", "{unit}", {}, {}},     {"{object_name}", "{unit_name}", {}, {}},
                                         {"{object}", {}, {}, {}},             {"{object_rel}", {}, {}, {}},
                                         {"{source}", {}, {}, {}},             {"{source_rel}", {}, {}, {}},
                                         {"{source_noext}", {}, {}, {}}};
    auto &id = result[0], &name = result[1], &object_path = result[2], &object_rel = result[3], &source = result[4],
         &source_rel = result[5], &source_noext = result[6];
    if (!object) {
        for (auto& entry : result)
            entry.reason = "no object is open";
        return result;
    }
    id.value = object->id;
    if (object->name.empty())
        name.reason = "this object has no name in the mapping";
    else
        name.value = object->name;
    SharedBuildUnit unit;
    std::optional<DiffUnitSettings> configured;
    try {
        configured = command_detail::configured_build_unit_settings(configuration, *object);
        unit = command_detail::effective_build_unit(configuration, *object);
    } catch (const std::exception& error) {
        for (auto* entry : {&object_path, &object_rel, &source, &source_rel, &source_noext})
            entry->reason = error.what();
        return result;
    }
    const auto folder = [&](std::string_view value) { return resolve_settings_path(project_root, value).lexically_normal(); };
    try {
        const bool explicit_object = configured && !configured->object_path.empty();
        if (unit.object_path.empty())
            object_path.reason = object_rel.reason = "no object path for this object";
        else if (configuration.rebuilt_root().empty() && !explicit_object)
            object_path.reason = object_rel.reason = "the objects folder is not set";
        else {
            const auto root = folder(configuration.rebuilt_root());
            const auto file = resolve_settings_path(root, unit.object_path).lexically_normal();
            object_path.value = utf8(file);
            const auto relative = file.lexically_relative(root);
            if (configuration.rebuilt_root().empty())
                object_rel.reason = "the objects folder is not set";
            else if (relative.empty() || *relative.begin() == "..")
                object_rel.reason = "the object is outside the objects folder";
            else
                object_rel.value = generic_utf8(relative);
        }
    } catch (const std::exception& error) {
        object_path.reason = object_rel.reason = error.what();
    }
    try {
        if (unit.source_path.empty())
            source.reason = source_rel.reason = source_noext.reason = "no source path for this object";
        else {
            const auto root = folder(configuration.source_root());
            const auto file = resolve_settings_path(root, unit.source_path).lexically_normal();
            source.value = utf8(file);
            const auto relative = file.lexically_relative(root);
            if (configuration.source_root().empty())
                source_rel.reason = source_noext.reason = "the source folder is not set";
            else if (relative.empty() || *relative.begin() == "..")
                source_rel.reason = source_noext.reason = "the source file is outside the source folder";
            else {
                source_rel.value = generic_utf8(relative);
                source_noext.value = generic_utf8(fs::path(relative).replace_extension());
            }
        }
    } catch (const std::exception& error) {
        source.reason = source_rel.reason = source_noext.reason = error.what();
    }
    return result;
}
ExpandedBuildCommand expand_build_command(std::string_view text, std::span<const PlaceholderValue> values,
                                          std::string_view object_label, BuildCommandSlot slot)
{
    ExpandedBuildCommand result;
    std::vector<command_detail::TemplatePart> parts;
    try {
        parts = command_detail::template_parts(text);
    } catch (const std::invalid_argument&) {
        result.problem = "The command has a { without a closing }. Write {{ and }} for a literal brace.";
        return result;
    }
    std::string line;
    bool quoted = false;
    for (std::size_t n = 0; n < parts.size(); ++n) {
        const auto& part = parts[n];
        if (part.kind == command_detail::TemplatePart::Kind::StrayClose) {
            result.problem = "The command has a } without an opening {. Write {{ and }} for a literal brace.";
            return result;
        }
        if (part.kind == command_detail::TemplatePart::Kind::Text) {
            if (std::ranges::count(part.text, '"') % 2 == 1)
                quoted = !quoted;
            line += part.text;
            continue;
        }
        const auto written = "{" + part.text + "}";
        const auto found = std::ranges::find_if(values, [&](const auto& entry) {
            return entry.name == written || (!entry.alias.empty() && entry.alias == written);
        });
        if (found == values.end()) {
            result.problem = "The command has an unknown placeholder " + written + ". Write {{ and }} for a literal brace.";
            return result;
        }
        if (!found->value) {
            result.problem = object_label.empty()
                ? std::string(build_command_slot_label(slot)) + " can't use " + written + ": " + found->reason + "."
                : "Can't build " + std::string(object_label) + ": " + written + " is not set (" + found->reason + ").";
            return result;
        }
        const auto& value = *found->value;
        const auto refused = object_label.empty() ? "Can't run " + std::string(build_command_slot_label(slot))
                                                  : "Can't build " + std::string(object_label);
        for (const char c : value) {
            const auto byte = static_cast<unsigned char>(c);
            if (byte < 32 || byte == 127) {
                result.problem = refused + ": its " + std::string(placeholder_subject(found->name)) +
                                 " has a control character, which cmd.exe cannot carry safely.";
                return result;
            }
            if (cmd_syntax.find(c) != std::string_view::npos) {
                result.problem = refused + ": its " + std::string(placeholder_subject(found->name)) +
                                 " has '" + std::string(1, c) + "', which cmd.exe " + std::string(cmd_meaning(c)) + ".";
                return result;
            }
        }
        if (!quoted && value.find_first_of(" ()") != std::string::npos)
            line += "\"" + double_trailing_backslashes(value) + "\"";
        else if (quoted && n + 1 < parts.size() && parts[n + 1].kind == command_detail::TemplatePart::Kind::Text &&
                 parts[n + 1].text.starts_with('"'))
            line += double_trailing_backslashes(value); // so the closing quote stays a quote
        else
            line += value;
    }
    try {
        validate_simple_command_text(line);
    } catch (const std::invalid_argument& error) {
        result.problem = error.what();
        return result;
    }
    result.line = std::move(line);
    return result;
}

// --- Preview ---

BuildFileSystem live_build_file_system(const std::optional<DiffBuildEnvironment>& environment, const fs::path& project_root)
{
    BuildFileSystem result;
    result.is_file = [](const fs::path& path) {
        std::error_code error;
        return fs::is_regular_file(path, error);
    };
    result.is_directory = [](const fs::path& path) {
        std::error_code error;
        return fs::is_directory(path, error);
    };
    auto overrides = std::make_shared<std::vector<detail::ProcessEnvironmentVariable>>();
    if (environment)
        try {
            if (const auto profile = detail::toolchain_environment_profile(environment->toolchain))
                *overrides = detail::resolve_toolchain_environment(
                    detail::derive_toolchain_environment(*profile, resolve_settings_path(project_root, environment->root)),
                    detail::current_process_variable);
        } catch (const std::exception&) {
            // The launch reports an unusable toolchain. The preview shows the inherited values.
        }
    result.variable = [overrides](std::string_view name) -> std::optional<std::string> {
        const auto native = from_utf8(name).native();
        for (const auto& entry : *overrides)
            if (same_text_ignoring_case(utf8(fs::path(entry.name)), name))
                return entry.value ? std::optional(utf8(fs::path(*entry.value))) : std::nullopt;
        const auto value = detail::current_process_variable(native);
        return value ? std::optional(utf8(fs::path(*value))) : std::nullopt;
    };
    return result;
}
ProgramLookup find_build_program(std::string_view line, const fs::path& run_in, const BuildFileSystem& files)
{
    ProgramLookup result;
    std::size_t at = 0;
    const auto skip = [&] {
        while (at < line.size() && (line[at] == ' ' || line[at] == '\t' || line[at] == '@'))
            ++at;
    };
    const auto word = [&] {
        skip();
        std::string value;
        if (at < line.size() && line[at] == '"') {
            const auto end = line.find('"', at + 1);
            value = std::string(line.substr(at + 1, (end == line.npos ? line.size() : end) - at - 1));
            at = end == line.npos ? line.size() : end + 1;
        } else {
            const auto end = line.find_first_of(" \t&|<>(),;=", at);
            value = std::string(line.substr(at, (end == line.npos ? line.size() : end) - at));
            at = end == line.npos ? line.size() : end;
        }
        return value;
    };
    result.word = word();
    if (result.word.empty())
        return result;
    static constexpr std::string_view built_in[] = {
        "assoc", "break", "call", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "dpath",
        "echo", "endlocal", "erase", "exit", "for", "ftype", "goto", "if", "keys", "md", "mkdir", "mklink",
        "move", "path", "pause", "popd", "prompt", "pushd", "rd", "rem", "ren", "rename", "rmdir", "set",
        "setlocal", "shift", "start", "time", "title", "type", "ver", "verify", "vol"};
    const bool command = std::ranges::any_of(built_in, [&](std::string_view name) { return same_text_ignoring_case(name, result.word); });
    if (command && same_text_ignoring_case(result.word, "call")) {
        // call runs a batch file or program; show where that one is.
        if (auto next = word(); !next.empty() && !next.starts_with(':'))
            result.word = std::move(next);
        else {
            result.place = ProgramPlace::BuiltIn;
            return result;
        }
    } else if (command) {
        result.place = ProgramPlace::BuiltIn;
        return result;
    }
    std::vector<std::string> extensions;
    {
        const auto pathext = files.variable ? files.variable("PATHEXT") : std::nullopt;
        std::string_view list = pathext && !pathext->empty() ? std::string_view(*pathext)
                                                            : ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";
        while (!list.empty()) {
            const auto end = list.find(';');
            if (const auto item = list.substr(0, end); !item.empty())
                extensions.emplace_back(item);
            list.remove_prefix(end == list.npos ? list.size() : end + 1);
        }
    }
    const auto given = from_utf8(result.word);
    const bool has_extension = given.filename().has_extension();
    const auto in = [&](const fs::path& folder) -> std::optional<fs::path> {
        const auto base = folder / given;
        if (has_extension && files.is_file && files.is_file(base))
            return base;
        for (const auto& extension : extensions) {
            auto candidate = base;
            candidate += from_utf8(extension);
            if (files.is_file && files.is_file(candidate))
                return candidate;
        }
        return std::nullopt;
    };
    if (result.word.find_first_of("\\/:") != std::string::npos) {
        // A path is not looked up on PATH.
        if (const auto found = in(given.is_absolute() ? fs::path{} : run_in)) {
            result.place = ProgramPlace::Given;
            result.file = found->lexically_normal();
        } else
            result.place = ProgramPlace::NotFound;
        return result;
    }
    const bool skip_run_in = files.variable && files.variable("NoDefaultCurrentDirectoryInExePath").has_value();
    if (!skip_run_in)
        if (const auto found = in(run_in)) {
            result.place = ProgramPlace::RunIn;
            result.file = found->lexically_normal();
            return result;
        }
    const auto path = files.variable ? files.variable("PATH") : std::nullopt;
    std::string_view list = path ? std::string_view(*path) : std::string_view{};
    while (!list.empty()) {
        const auto end = list.find(';');
        auto entry = std::string(list.substr(0, end));
        list.remove_prefix(end == list.npos ? list.size() : end + 1);
        std::erase(entry, '"');
        if (entry.empty())
            continue;
        auto folder = from_utf8(entry);
        if (folder.is_relative())
            folder = run_in / folder;
        if (const auto found = in(folder)) {
            result.place = ProgramPlace::Path;
            result.file = found->lexically_normal();
            return result;
        }
    }
    result.place = ProgramPlace::NotFound;
    return result;
}
BuildPreview preview_build_command(std::string_view text, BuildCommandSlot slot, std::string_view run_in,
                                   const DiffConfiguration& configuration, const fs::path& project_root,
                                   const SharedBuildUnit* object, const BuildFileSystem& files)
{
    BuildPreview result;
    result.placeholders = placeholder_values(configuration, project_root, object);
    result.expanded = expand_build_command(text, result.placeholders,
                                           object ? build_object_label(*object, configuration) : std::string{}, slot);
    try {
        result.run_in = resolve_settings_path(project_root, run_in.empty() ? "." : run_in).lexically_normal();
        validate_simple_run_in(result.run_in, files.remote_drive, run_in.empty());
        result.run_in_exists = files.is_directory && files.is_directory(result.run_in);
        if (!result.run_in_exists)
            result.run_in_problem = "The Run in folder does not exist.";
    } catch (const std::exception& error) {
        result.run_in_problem = error.what();
    }
    if (result.expanded.line)
        result.program = find_build_program(*result.expanded.line, result.run_in, files);
    else if (text.find_first_of("{}") == std::string_view::npos)
        result.program = find_build_program(text, result.run_in, files);
    return result;
}

// --- Approval on this machine ---

std::vector<FileBuildCommand> file_build_commands(const DiffConfiguration& configuration)
{
    std::vector<FileBuildCommand> result;
    if (!configuration.object_command().empty())
        result.push_back({"object_command", BuildCommandSlot::OneObject, configuration.object_command(),
                          file_source(configuration, "build.object_command")});
    if (!configuration.command().empty())
        result.push_back({"command", BuildCommandSlot::Everything, configuration.command(),
                          file_source(configuration, "build.command")});
    for (const auto& [key, unit] : configuration.units())
        if (!unit.build_command.empty())
            result.push_back({"unit:" + key, BuildCommandSlot::ObjectOnly, unit.build_command,
                              file_source(configuration, "units." + key + ".build_command")});
    return result;
}
BuildApprovals::BuildApprovals(BuildApprovalStore& store, std::string project_root, std::string authority,
                               EarlierKey earlier_key)
    : store_(store), root_(std::move(project_root)), authority_(std::move(authority)), earlier_key_(std::move(earlier_key))
{
}
std::string BuildApprovals::earlier_group(std::string_view project_root)
{
    return "localBuild/v1/" + hex_sha256(project_root);
}
std::string BuildApprovals::group() const { return "localBuild/v2/" + hex_sha256(root_); }
namespace
{
std::string entry_name(std::string_view text, std::string_view run_in)
{
    std::string key = "diffzilla/build-approval/v2";
    key += '\0';
    key += run_in;
    key += '\0';
    key += text;
    return hex_sha256(key);
}
} // namespace
bool BuildApprovals::approved(std::string_view text, std::string_view run_in) const
{
    if (const auto stored = store_.value(group() + "/approved/" + entry_name(text, run_in)))
        if (const auto record = decode_record(*stored);
            record && !authority_.empty() && record->authority == authority_ && record->run_in == run_in && record->text == text)
            return true;
    return earlier_approved(text, run_in);
}
bool BuildApprovals::earlier_approved(std::string_view text, std::string_view run_in) const
{
    if (!earlier_key_ || authority_.empty())
        return false;
    const auto group = earlier_group(root_);
    const auto approved = store_.value(group + "/simple/approved");
    if (!approved || approved->empty() || store_.value(group + "/simple/revoked") != std::optional<std::string>("false") ||
        store_.value(group + "/simple/authority") != std::optional(authority_) ||
        store_.value(group + "/simple/approved_epoch").value_or("") != store_.value(group + "/revocation_epoch").value_or(""))
        return false;
    const auto key = earlier_key_(text, run_in);
    return key && *key == *approved;
}
std::optional<ApprovedBuildCommand> BuildApprovals::approved(const SelectedBuildCommand& command,
                                                             std::string_view run_in) const
{
    if (!approved(command.command.text, run_in))
        return std::nullopt;
    return ApprovedBuildCommand(command, std::string(run_in));
}
void BuildApprovals::approve(std::string_view approval_slot, std::string_view text, std::string_view run_in)
{
    validate_simple_command_text(text);
    if (authority_.empty())
        throw std::invalid_argument("This machine has no identity for approvals.");
    std::uint64_t sequence = 0;
    if (const auto stored = store_.value(group() + "/sequence")) {
        const auto read = std::from_chars(stored->data(), stored->data() + stored->size(), sequence);
        if (read.ec != std::errc{})
            sequence = 0;
    }
    ++sequence;
    store_.set(group() + "/approved/" + entry_name(text, run_in),
               encode_record({authority_, std::string(approval_slot), std::string(run_in), std::string(text), sequence}));
    store_.set(group() + "/sequence", std::to_string(sequence));
    if (!store_.sync())
        throw std::runtime_error("Cannot save the approval in the application settings.");
}
ApprovedBuildCommand BuildApprovals::approve(const SelectedBuildCommand& command, std::string_view run_in)
{
    approve(command.approval_slot, command.command.text, run_in);
    return ApprovedBuildCommand(command, std::string(run_in));
}
std::optional<std::string> BuildApprovals::earlier_text(std::string_view approval_slot, std::string_view text) const
{
    std::optional<Record> latest;
    for (const auto& name : store_.child_keys(group() + "/approved"))
        if (const auto stored = store_.value(group() + "/approved/" + name))
            if (const auto record = decode_record(*stored);
                record && record->authority == authority_ && record->slot == approval_slot &&
                (!latest || record->sequence > latest->sequence))
                latest = record;
    if (!latest || latest->text == text)
        return std::nullopt;
    return latest->text;
}
std::vector<FileBuildCommand> BuildApprovals::unapproved(std::span<const FileBuildCommand> commands,
                                                         std::string_view run_in) const
{
    std::vector<FileBuildCommand> result;
    for (const auto& command : commands)
        if (!approved(command.text, run_in))
            result.push_back(command);
    return result;
}
void BuildApprovals::forget_all(std::string_view new_epoch)
{
    if (new_epoch.empty() || store_.value(earlier_group(root_) + "/revocation_epoch") == std::optional<std::string>(new_epoch))
        throw std::invalid_argument("Forgetting approvals needs a new epoch.");
    store_.remove(group());
    store_.set(earlier_group(root_) + "/revocation_epoch", std::string(new_epoch));
    if (!store_.sync())
        throw std::runtime_error("Cannot forget the approvals in the application settings. They may return after a restart.");
}

// --- From the earlier command settings ---

std::string windows_command_line(std::span<const std::string> words)
{
    std::string result;
    for (const auto& word : words) {
        if (!result.empty())
            result += ' ';
        result += command_word(word);
    }
    return result;
}
MovedBuildCommands move_shared_build_commands(const DiffConfiguration& configuration)
{
    MovedBuildCommands result;
    const auto source_root = from_utf8(configuration.source_root().empty() ? "." : configuration.source_root());
    struct Moved {
        std::string line;
        fs::path folder;
    };
    const auto move = [&](std::string_view scope) -> std::optional<Moved> {
        const auto found = configuration.build_commands().find(std::string(scope));
        if (found == configuration.build_commands().end())
            return std::nullopt;
        const auto& command = found->second;
        auto folder = (command.directory.empty() ? source_root : source_root / from_utf8(command.directory)).lexically_normal();
        // "a/b/" is the same folder as "a/b"; a trailing separator would show in the line.
        if (!folder.has_filename() && folder.has_relative_path())
            folder = folder.parent_path();
        const auto program = from_utf8(command.program);
        std::string word = command.program;
        if (program.is_absolute())
            word = utf8(program.lexically_normal().make_preferred());
        else if (program.has_parent_path()) {
            // A program path was relative to the source folder; the line runs in the command's folder.
            const auto file = (source_root / program).lexically_normal();
            auto relative = file.lexically_relative(folder);
            if (relative.empty())
                relative = file;
            word = utf8(relative.make_preferred());
            if (!relative.has_parent_path() && !relative.is_absolute())
                word = ".\\" + word;
        }
        std::vector<std::string> words{word};
        words.insert(words.end(), command.arguments.begin(), command.arguments.end());
        try {
            return Moved{windows_command_line(words), folder};
        } catch (const std::invalid_argument& error) {
            result.problems.push_back("[build." + std::string(scope) + "]: " + error.what());
            return std::nullopt;
        }
    };
    const auto unit = move("unit"), all = move("all");
    if (unit) {
        result.object_command = unit->line;
        result.run_in = run_in_text(unit->folder, {});
    }
    if (all) {
        result.command = all->line;
        if (!unit)
            result.run_in = run_in_text(all->folder, {});
        else if (!same_path(all->folder, unit->folder)) {
            // One Run in serves both commands, so Build everything changes folder first.
            auto relative = all->folder.lexically_relative(unit->folder);
            if (relative.empty())
                relative = all->folder;
            result.command = "cd /d " + command_word(utf8(relative.make_preferred())) + " && " + all->line;
        }
    }
    return result;
}
BuildCommandOffer offer_earlier_command(const EarlierLocalCommand& command, const fs::path& project_root,
                                        const EarlierObjectFacts* object)
{
    BuildCommandOffer result;
    result.object_id = command.object_id;
    result.run_in = run_in_text(command.working_directory, project_root);
    std::vector<std::string> words{utf8(command.program.lexically_normal().make_preferred())};
    for (const auto& argument : command.arguments) {
        if (object) {
            if (!object->id.empty() && argument == object->id) {
                words.push_back("{object_id}");
                continue;
            }
            if (!object->name.empty() && argument == object->name) {
                words.push_back("{object_name}");
                continue;
            }
            const auto path = from_utf8(argument);
            if (path.is_absolute() && !object->object.empty() && same_path(path, object->object)) {
                words.push_back("{object}");
                continue;
            }
            if (path.is_absolute() && !object->source.empty() && same_path(path, object->source)) {
                words.push_back("{source}");
                continue;
            }
        }
        words.push_back(escape_braces(argument));
    }
    // A derived toolchain: MSVCDir is <root>\VC98 for VC6 and <root>\VC for VC5, and the other variables follow.
    std::vector<std::string> derived_names;
    const auto variable = [&](std::string_view name) -> const std::pair<std::string, std::optional<std::string>>* {
        const auto found = std::ranges::find_if(command.variables, [&](const auto& entry) { return same_text_ignoring_case(entry.first, name); });
        return found == command.variables.end() ? nullptr : &*found;
    };
    if (const auto* msvc = variable("MSVCDir"); msvc && msvc->second) {
        const auto folder = from_utf8(*msvc->second).lexically_normal();
        const auto leaf = utf8(folder.filename());
        const auto profile = same_text_ignoring_case(leaf, "VC98") ? std::optional(detail::ToolchainEnvironmentProfile::Msvc6)
                             : same_text_ignoring_case(leaf, "VC") ? std::optional(detail::ToolchainEnvironmentProfile::Msvc5)
                                                                   : std::nullopt;
        if (profile && folder.is_absolute()) {
            const auto layout = detail::toolchain_environment_layout(*profile, folder.parent_path());
            bool matches = true;
            for (const auto& expected : layout.variables) {
                const auto* stored = variable(expected.name);
                if (expected.removed) {
                    matches = matches && stored && !stored->second;
                    continue;
                }
                std::string joined;
                for (const auto& entry : expected.entries)
                    joined += (joined.empty() ? "" : ";") + utf8(entry.path);
                matches = matches && stored && stored->second &&
                          (expected.append_inherited
                               ? stored->second->size() >= joined.size() &&
                                     same_text_ignoring_case(std::string_view(*stored->second).substr(0, joined.size()), joined)
                               : same_text_ignoring_case(*stored->second, joined));
            }
            if (matches) {
                result.environment = DiffBuildEnvironment{std::string(detail::toolchain_environment_profile_name(*profile)),
                                                          generic_utf8(layout.root)};
                for (const auto& expected : layout.variables)
                    derived_names.push_back(expected.name);
            }
        }
    }
    if (command.frozen_environment)
        result.dropped.push_back("The frozen environment. The command now gets the environment diffzilla was started with.");
    else if (!command.inherit)
        result.dropped.push_back("Turning off the inherited environment. The command now gets the environment diffzilla was started with.");
    std::string prefix;
    if (!command.setup_script.empty())
        result.dropped.push_back("The variables captured from " + utf8(command.setup_script) +
                                 ". To run the script at each build, start the command with call \"" +
                                 utf8(command.setup_script) + "\" &&");
    else
        for (const auto& [name, value] : command.variables) {
            if (std::ranges::any_of(derived_names, [&](const auto& derived) { return same_text_ignoring_case(derived, name); }))
                continue;
            const auto text = name + "=" + value.value_or("");
            if (std::ranges::any_of(text, [](char c) {
                    const auto byte = static_cast<unsigned char>(c);
                    return byte < 32 || byte == 127 || c == '"' || c == '%' || c == '!';
                }))
                result.dropped.push_back("The variable " + name + ", whose value a cmd.exe line cannot carry safely.");
            else
                prefix += "set \"" + escape_braces(text) + "\" && ";
        }
    try {
        result.line = prefix + windows_command_line(words);
    } catch (const std::invalid_argument& error) {
        result.problem = error.what();
        result.line.clear();
    }
    return result;
}

// --- Launch ---

std::chrono::minutes build_timeout(const DiffConfiguration& configuration)
{
    return std::chrono::minutes(configuration.build_timeout_minutes().value_or(30));
}
BuildLaunch prepare_build_launch(const ApprovedBuildCommand& approved, const DiffConfiguration& configuration,
                                 const fs::path& project_root, const SharedBuildUnit* object,
                                 const detail::InheritedEnvironment& inherited)
{
    const auto& selected = approved.command();
    if (selected.uses_object && !object)
        throw std::invalid_argument("No object is open. Open it again and build.");
    const auto* used = selected.uses_object ? object : nullptr;
    const auto values = placeholder_values(configuration, project_root, used);
    const auto expanded = expand_build_command(selected.command.text, values,
                                               used ? build_object_label(*used, configuration) : std::string{},
                                               selected.slot);
    if (!expanded.line)
        throw std::invalid_argument(expanded.problem);
    std::vector<detail::ProcessEnvironmentVariable> variables;
    if (const auto& environment = configuration.build_environment()) {
        try {
            const auto profile = detail::toolchain_environment_profile(environment->toolchain);
            if (!profile)
                throw std::runtime_error("Unknown toolchain " + environment->toolchain);
            variables = detail::resolve_toolchain_environment(
                detail::derive_toolchain_environment(*profile, resolve_settings_path(project_root, environment->root)),
                inherited);
        } catch (const std::runtime_error& error) {
            throw std::invalid_argument("The toolchain in [build.environment] cannot be used: " + std::string(error.what()));
        }
    }
    return {simple_command_proposal(*expanded.line, approved.run_in(), project_root, std::move(variables)),
            *expanded.line, build_timeout(configuration)};
}

// --- After the build ---

ObjectFileState object_file_state(const fs::path& path)
{
    ObjectFileState state;
    std::error_code error;
    if (!fs::is_regular_file(path, error))
        return state;
    state.exists = true;
    state.size = fs::file_size(path, error);
    state.written = fs::last_write_time(path, error);
    return state;
}
std::optional<std::string> unchanged_object_message(bool succeeded, const ObjectFileState& before,
                                                    const ObjectFileState& after, const fs::path& object_file)
{
    if (!succeeded || before != after)
        return std::nullopt;
    return "Build succeeded, but " + utf8(object_file.filename()) + " in " +
           utf8(object_file.parent_path().lexically_normal().make_preferred()) +
           " did not change. Check the Objects folder in Settings.";
}
} // namespace diffzilla::build
