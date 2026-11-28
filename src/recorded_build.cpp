#include "recorded_build.hpp"
#include "include_scan.hpp"
#include "process_runner.hpp"
#include "toolchain_environment.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <random>
#include <set>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace diffzilla::detail
{
namespace
{
using Json = nlohmann::json;
std::string utf8(const std::filesystem::path& path, bool generic = false) {
    const auto text = generic ? path.generic_u8string() : path.u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}
std::string lower(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}
bool option(std::string_view token) { return token.size() > 1 && (token[0] == '/' || token[0] == '-'); }
// Compiler options whose value may follow as the next argument.
bool separate_value(std::string_view token)
{
    static constexpr std::array<std::string_view, 6> names{"I", "D", "U", "FI", "AI", "FU"};
    return option(token) && std::ranges::find(names, token.substr(1)) != names.end();
}
std::optional<std::string> text_field(const Json& object, const char* field)
{
    const auto value = object.find(field);
    if (value == object.end() || value->is_null()) return std::nullopt;
    if (!value->is_string()) throw std::runtime_error(std::string("Invocation field ") + field + " is not text");
    return value->get<std::string>();
}
// Arguments as the tool saw them: the variable, the command line with captured
// response files expanded, then the trailing variable. The recorder captures
// only response files named on the command line, so one that names another is
// refused rather than recorded with a reference to a file that may be gone.
std::optional<std::vector<std::string>> expanded(const Json& record, const char* before, const char* after,
                                                 std::string& reason)
{
    const auto& environment = record.at("environment");
    std::vector<std::string> out;
    if (*before)
        if (const auto value = text_field(environment, before)) out = split_msvc_arguments(*value);
    std::size_t response = 0;
    for (const auto& argument : record.at("arguments")) {
        const auto text = argument.get<std::string>();
        if (text.size() > 1 && text[0] == '@') {
            const auto& files = record.at("response_files");
            if (response >= files.size()) throw std::runtime_error("No response file was recorded for this argument");
            const auto& file = files.at(response++);
            const auto content = text_field(file, "text");
            if (!content) {
                reason = "response file " + text.substr(1) + " was not captured";
                return std::nullopt;
            }
            for (auto& token : split_msvc_arguments(*content)) {
                if (token.size() > 1 && token[0] == '@') {
                    reason = "response file " + text.substr(1) + " refers to another response file, " + token.substr(1);
                    return std::nullopt;
                }
                out.push_back(std::move(token));
            }
        } else
            out.push_back(text);
    }
    if (*after)
        if (const auto value = text_field(environment, after))
            for (auto& token : split_msvc_arguments(*value)) out.push_back(std::move(token));
    return out;
}
// The log's records with their invocation numbers; blank lines are skipped.
std::vector<Json> log_records(std::string_view log)
{
    std::vector<Json> out;
    for (std::size_t begin = 0; begin < log.size();) {
        auto end = log.find('\n', begin);
        if (end == std::string_view::npos) end = log.size();
        auto line = log.substr(begin, end - begin);
        begin = end + 1;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.empty()) continue;
        const auto index = out.size();
        if (index >= 100000) throw std::runtime_error("The log lists more than 100000 invocations");
        Json record;
        try {
            record = Json::parse(line);
        } catch (const Json::exception&) {
            throw std::runtime_error("Log line " + std::to_string(index + 1) + " is not JSON");
        }
        if (!record.is_object() || record.value("schema", "") != "diffzilla.tool-invocation" ||
            record.value("version", 0) != 1)
            throw std::runtime_error("Log line " + std::to_string(index + 1) + " is not a diffzilla.tool-invocation v1 record");
        out.push_back(std::move(record));
    }
    return out;
}
// Text a batch file carries unchanged: percent signs doubled and, outside the
// quotes cmd sees, its operators escaped. Control characters cannot be carried.
std::string batch_text(std::string_view text, bool quoted, std::string_view what)
{
    std::string out;
    for (const char c : text) {
        if (static_cast<unsigned char>(c) < 0x20 && c != '\x01')
            throw std::runtime_error(std::string(what) + " contains a control character");
        if (c == '"') quoted = !quoted;
        if (c == '%') out += '%';
        else if (!quoted && std::string_view("^&|<>()").find(c) != std::string_view::npos) out += '^';
        out += c;
    }
    return out;
}
std::string batch_quoted(std::string_view text, std::string_view what)
{
    if (text.find('"') != std::string_view::npos) throw std::runtime_error(std::string(what) + " contains a double quote");
    return '"' + batch_text(text, true, what) + '"';
}
// UTF-8 text as response-file bytes: unchanged when ASCII, else UTF-16LE with a BOM.
std::string response_bytes(std::string_view text)
{
    if (std::ranges::all_of(text, [](char c) { return static_cast<unsigned char>(c) < 0x80; })) return std::string(text);
    std::u16string wide;
    for (std::size_t n = 0; n < text.size();) {
        const auto c = static_cast<unsigned char>(text[n]);
        const int length = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (!length || n + length > text.size()) throw std::runtime_error("A response file is not UTF-8");
        char32_t code = length == 1 ? c : c & (0x7f >> length);
        for (int k = 1; k < length; ++k) code = (code << 6) | (static_cast<unsigned char>(text[n + k]) & 0x3f);
        n += length;
        if (code >= 0x10000) {
            code -= 0x10000;
            wide += char16_t(0xd800 + (code >> 10));
            wide += char16_t(0xdc00 + (code & 0x3ff));
        } else
            wide += char16_t(code);
    }
    std::string out = "\xff\xfe";
    for (const auto unit : wide) {
        out += char(unit & 0xff);
        out += char(unit >> 8);
    }
    return out;
}
// Begin and end of each argument in a command line, by the same rules as
// split_msvc_arguments.
std::vector<std::pair<std::size_t, std::size_t>> argument_spans(std::string_view text)
{
    std::vector<std::pair<std::size_t, std::size_t>> out;
    std::size_t n = 0;
    while (true) {
        while (n < text.size() && (text[n] == ' ' || text[n] == '\t' || text[n] == '\r' || text[n] == '\n')) ++n;
        if (n >= text.size()) return out;
        const auto begin = n;
        bool quoted = false;
        for (; n < text.size(); ++n) {
            const char c = text[n];
            if (!quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) break;
            if (c == '\\') {
                std::size_t slashes = 0;
                while (n < text.size() && text[n] == '\\') ++slashes, ++n;
                if (n < text.size() && text[n] == '"' && !(slashes % 2)) quoted = !quoted;
                else if (n >= text.size() || text[n] != '"') --n;
                continue;
            }
            if (c == '"') quoted = !quoted;
        }
        out.emplace_back(begin, n);
    }
}
std::string object_name(std::string_view source)
{
    return utf8(std::filesystem::path(std::u8string(source.begin(), source.end())).stem()) + ".obj";
}
} // namespace
std::vector<std::string> split_msvc_arguments(std::string_view text)
{
    std::vector<std::string> out;
    std::size_t n = 0;
    while (true) {
        while (n < text.size() && (text[n] == ' ' || text[n] == '\t' || text[n] == '\r' || text[n] == '\n')) ++n;
        if (n >= text.size()) return out;
        std::string token;
        bool quoted = false;
        for (; n < text.size(); ++n) {
            const char c = text[n];
            if (!quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) break;
            if (c == '\\') {
                std::size_t slashes = 0;
                while (n < text.size() && text[n] == '\\') ++slashes, ++n;
                if (n < text.size() && text[n] == '"') {
                    token.append(slashes / 2, '\\');
                    if (slashes % 2) token += '"';
                    else quoted = !quoted;
                } else {
                    token.append(slashes, '\\');
                    --n;
                }
                continue;
            }
            if (c == '"') quoted = !quoted;
            else token += c;
        }
        out.push_back(std::move(token));
    }
}
static Json build_records(std::string_view log, std::vector<std::size_t>* compile_invocations)
{
    Json compiles = Json::array(), links = Json::array(), archives = Json::array(), skipped = Json::array(),
         notes = Json::array();
    const auto records = log_records(log);
    for (std::size_t index = 0; index < records.size(); ++index) {
        const auto& record = records[index];
        const auto tool = record.at("tool").get<std::string>();
        const auto directory = record.at("directory").get<std::string>();
        const auto real = record.at("real").get<std::string>();
        const auto skip = [&](std::string reason) {
            skipped.push_back({{"invocation", index}, {"tool", tool}, {"reason", std::move(reason)}});
        };
        if (!record.at("exit_code").is_number_integer() || record.at("exit_code").get<long long>() != 0) {
            skip("the tool failed");
            continue;
        }
        std::string reason;
        if (tool == "link" || tool == "lib") {
            // LINK reads LINK and _LINK_; LIB takes its options from the command line only.
            const auto arguments = tool == "link" ? expanded(record, "LINK", "_LINK_", reason)
                                                  : expanded(record, "", "", reason);
            if (!arguments) {
                skip(reason);
                continue;
            }
            Json inputs = Json::array();
            Json output = nullptr;
            for (const auto& token : *arguments)
                if (!option(token)) inputs.push_back(token);
                else if (lower(token.substr(1, 4)) == "out:") output = token.substr(5);
            (tool == "link" ? links : archives)
                .push_back({{"invocation", index},
                            {"directory", directory},
                            {"arguments", *arguments},
                            {"inputs", std::move(inputs)},
                            {"output", std::move(output)}});
            continue;
        }
        if (tool != "cl" && tool != "ml")
            throw std::runtime_error("Log line " + std::to_string(index + 1) + " runs an unknown tool");
        const auto arguments = tool == "cl" ? expanded(record, "CL", "_CL_", reason) : expanded(record, "ML", "_ML_", reason);
        if (!arguments) {
            skip(reason);
            continue;
        }
        std::vector<std::string> options, sources;
        std::optional<std::string> object;
        bool compile_only = false;
        for (std::size_t n = 0; n < arguments->size(); ++n) {
            const auto& token = (*arguments)[n];
            if (lower(token) == "/link" || lower(token) == "-link") break; // Linker options follow.
            if (separate_value(token) && n + 1 < arguments->size()) {
                options.push_back(token);
                options.push_back((*arguments)[++n]);
            } else if (option(token) && (token.substr(1) == "Tc" || token.substr(1) == "Tp") &&
                       n + 1 < arguments->size()) {
                sources.push_back(token + '\x1f' + (*arguments)[++n]);
            } else if (option(token) && token.size() > 3 && (token.substr(1, 2) == "Tc" || token.substr(1, 2) == "Tp")) {
                sources.push_back(token);
            } else if (option(token)) {
                if (token.substr(1, 2) == "Fo") object = token.substr(3);
                if (token.substr(1) == "c") compile_only = true;
                options.push_back(token);
            } else {
                const auto extension = lower(utf8(std::filesystem::path(std::u8string(token.begin(), token.end())).extension()));
                if (tool == "cl" ? extension == ".c" || extension == ".cpp" || extension == ".cxx" || extension == ".cc"
                                 : extension == ".asm")
                    sources.push_back(token);
                else if (compile_only)
                    notes.push_back("Invocation " + std::to_string(index) + " passes " + token + " to " + tool +
                                    " with /c");
            }
        }
        if (sources.empty()) {
            skip("no source file");
            continue;
        }
        if (!compile_only)
            notes.push_back("Invocation " + std::to_string(index) + " also links; that link step is not listed");
        for (const auto& entry : sources) {
            std::vector<std::string> source_arguments;
            std::string file = entry;
            if (const auto mark = entry.find('\x1f'); mark != std::string::npos) {
                source_arguments = {entry.substr(0, mark), entry.substr(mark + 1)};
                file = entry.substr(mark + 1);
            } else if (option(entry)) {
                source_arguments = {entry};
                file = entry.substr(3);
            } else
                source_arguments = {entry};
            Json arguments_json = Json::array({real});
            for (const auto& o : options) arguments_json.push_back(o);
            for (const auto& s : source_arguments) arguments_json.push_back(s);
            Json output = nullptr;
            if (!object || object->empty()) output = object_name(file);
            else if (object->back() == '\\' || object->back() == '/') output = *object + object_name(file);
            else if (sources.size() == 1)
                output = std::filesystem::path(std::u8string(object->begin(), object->end())).has_extension()
                             ? *object
                             : *object + ".obj";
            Json entry_json{{"directory", directory}, {"arguments", std::move(arguments_json)}, {"file", file}};
            if (!output.is_null()) entry_json["output"] = std::move(output);
            compiles.push_back(std::move(entry_json));
            if (compile_invocations) compile_invocations->push_back(index);
        }
    }
    return {{"schema", "diffzilla.recorded-build"},
            {"version", 1},
            {"invocations", records.size()},
            {"compile_commands", std::move(compiles)},
            {"links", std::move(links)},
            {"archives", std::move(archives)},
            {"skipped", std::move(skipped)},
            {"notes", std::move(notes)}};
}
Json recorded_build(std::string_view log) { return build_records(log, nullptr); }
namespace
{
void check_name(std::string_view name)
{
    if (name.empty() || !std::ranges::all_of(name, [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_' || c == '.'; }))
        throw std::runtime_error("Use only letters, digits, '-', '_' and '.' in a replay script name");
}
bool succeeded(const Json& record)
{
    return record.at("exit_code").is_number_integer() && record.at("exit_code").get<long long>() == 0;
}
// The batch lines that run one recorded invocation and stop on its failure.
std::string invocation_lines(const Json& record, const std::string& number, std::string_view name,
                             std::vector<std::pair<std::string, std::string>>& response_files)
{
    std::string out = "cd /d " + batch_quoted(record.at("directory").get<std::string>(), "A directory") + " || exit /b 1\r\n";
    for (const auto& [variable, value] : record.at("environment").items()) {
        if (variable.empty() || !std::ranges::all_of(variable, [](unsigned char c) { return std::isalnum(c) || c == '_'; }))
            throw std::runtime_error("Invocation " + number + " records an unusual variable name");
        out += "set \"" + variable + "=" +
               (value.is_null() ? std::string() : batch_text(value.get<std::string>(), true, "A variable")) + "\"\r\n";
    }
    // The command line stays as recorded; each response file argument names
    // its captured copy beside the script.
    auto line = record.at("command_line").get<std::string>();
    const auto spans = argument_spans(line);
    const auto& arguments = record.at("arguments");
    if (spans.size() != arguments.size())
        throw std::runtime_error("Invocation " + number + "'s arguments do not match its command line");
    const auto& files = record.at("response_files");
    std::size_t response = 0;
    std::vector<std::pair<std::pair<std::size_t, std::size_t>, std::string>> replacements;
    for (std::size_t n = 0; n < spans.size(); ++n) {
        const auto argument = arguments.at(n).get<std::string>();
        const auto text = std::string_view(line).substr(spans[n].first, spans[n].second - spans[n].first);
        if (split_msvc_arguments(text) != std::vector<std::string>{argument})
            throw std::runtime_error("Invocation " + number + "'s arguments do not match its command line");
        if (argument.size() < 2 || argument[0] != '@') continue;
        if (response >= files.size()) throw std::runtime_error("No response file was recorded for this argument");
        const auto content = text_field(files.at(response), "text");
        if (!content)
            throw std::runtime_error("Invocation " + number + " used response file " + argument.substr(1) +
                                     ", which was not recorded");
        auto file = std::string(name) + "." + number + "." + std::to_string(++response) + ".rsp";
        response_files.emplace_back(file, response_bytes(*content));
        replacements.push_back({spans[n], std::move(file)});
    }
    for (auto at = replacements.rbegin(); at != replacements.rend(); ++at)
        line.replace(at->first.first, at->first.second - at->first.first, "@\"\x01" + at->second + "\"");
    auto escaped = batch_text(line, false, "A command line");
    for (std::size_t at; (at = escaped.find('\x01')) != std::string::npos;) escaped.replace(at, 1, "%~dp0");
    out += batch_quoted(record.at("real").get<std::string>(), "A tool path") + " " + escaped + "\r\n";
    out += "if %errorlevel% neq 0 exit /b %errorlevel%\r\n";
    return out;
}
std::filesystem::path native(std::string_view text) { return std::filesystem::path(std::u8string(text.begin(), text.end())); }
std::string key(const std::filesystem::path& path) { return lower(utf8(path.lexically_normal())); }
// A file name in an NMAKE dependency line or command.
std::string make_text(std::string_view text)
{
    std::string out;
    for (const char c : text) {
        if (c == '$') out += '$';
        else if (c == '#' || c == '^') out += '^';
        out += c;
    }
    return out;
}
std::string make_name(const std::filesystem::path& path) { return '"' + make_text(utf8(path)) + '"'; }
// A quoted CMake argument.
std::string cmake_name(const std::string& text)
{
    if (text.find(';') != std::string::npos) throw std::runtime_error("The path " + text + " contains a ';'");
    std::string out = "\"";
    for (const char c : text) {
        if (c == '\\' || c == '"' || c == '$') out += '\\';
        out += c;
    }
    return out + '"';
}
} // namespace
RecordedBuildScript recorded_build_script(std::string_view log, std::string_view name)
{
    check_name(name);
    RecordedBuildScript out;
    out.script = "@echo off\r\n"
                 "rem Replays a build recorded by diffzilla record-build. Each tool runs in its\r\n"
                 "rem recorded directory with its recorded variables and command line.\r\n"
                 "setlocal DisableDelayedExpansion\r\n";
    const auto records = log_records(log);
    for (std::size_t index = 0; index < records.size(); ++index) {
        const auto& record = records[index];
        const auto number = std::to_string(index + 1);
        const auto tool = batch_text(record.at("tool").get<std::string>(), true, "A tool name");
        if (!succeeded(record)) {
            out.script += "rem " + number + ": " + tool + " failed when recorded; not replayed\r\n";
            ++out.skipped;
            continue;
        }
        out.script += "rem " + number + ": " + tool + "\r\n" + invocation_lines(record, number, name, out.response_files);
        ++out.replayed;
    }
    out.script += "exit /b 0\r\n";
    return out;
}
static RecordedBuildMakefile replay_rules(std::string_view log, const std::filesystem::path& directory,
                                          const std::string& name, bool cmake)
{
    check_name(name);
    if (!directory.is_absolute()) throw std::runtime_error("A replay makefile needs an absolute path");
    std::vector<std::size_t> compile_invocations;
    const auto build = build_records(log, &compile_invocations);
    const auto records = log_records(log);
    RecordedBuildMakefile out;
    // Each successful invocation's output and the files it reads.
    struct Rule {
        std::filesystem::path output;
        std::vector<std::filesystem::path> inputs;
    };
    std::map<std::size_t, Rule> rules;
    std::map<std::string, std::size_t> producers;
    const auto produce = [&](std::size_t invocation, const Json& from, std::vector<std::filesystem::path> inputs) {
        if (rules.contains(invocation))
            throw std::runtime_error("Invocation " + std::to_string(invocation + 1) +
                                     " builds several outputs; a makefile rule needs one");
        if (!from.contains("output") || from.at("output").is_null())
            throw std::runtime_error("Invocation " + std::to_string(invocation + 1) + " has no known output");
        const auto output = (native(from.at("directory").get<std::string>()) / native(from.at("output").get<std::string>())).lexically_normal();
        if (!producers.emplace(key(output), invocation).second)
            throw std::runtime_error("Invocations " + std::to_string(producers.at(key(output)) + 1) + " and " +
                                     std::to_string(invocation + 1) + " both build " + utf8(output));
        rules.emplace(invocation, Rule{output, std::move(inputs)});
    };
    const auto& compiles = build.at("compile_commands");
    // Headers shared by many compiles are read once.
    IncludeScanCache cache;
    for (std::size_t n = 0; n < compiles.size(); ++n) {
        const auto& entry = compiles.at(n);
        const auto& record = records.at(compile_invocations.at(n));
        const auto base = native(entry.at("directory").get<std::string>());
        const auto source = (base / native(entry.at("file").get<std::string>())).lexically_normal();
        std::vector<std::filesystem::path> inputs{source};
        const auto extension = lower(utf8(source.extension()));
        if (extension != ".asm") {
            const auto& arguments = entry.at("arguments");
            std::vector<std::string> options;
            for (std::size_t k = 1; k < arguments.size(); ++k) options.push_back(arguments.at(k).get<std::string>());
            const auto include = text_field(record.at("environment"), "INCLUDE");
            const auto search = compile_search(options, base, include ? std::optional<std::string_view>(*include) : std::nullopt);
            for (auto& file :
                 include_closure(source, search.forced_includes, search.directories, out.scanned_files, {}, &cache).files)
                inputs.push_back(std::move(file));
        }
        produce(compile_invocations.at(n), entry, std::move(inputs));
    }
    for (const auto* lines : {&build.at("archives"), &build.at("links")})
        for (const auto& line : *lines) {
            const auto base = native(line.at("directory").get<std::string>());
            std::vector<std::filesystem::path> inputs;
            for (const auto& input : line.at("inputs")) inputs.push_back((base / native(input.get<std::string>())).lexically_normal());
            produce(line.at("invocation").get<std::size_t>(), line, std::move(inputs));
        }
    out.makefile = "# Replays a build recorded by diffzilla record-build. Each rule runs one\r\n"
                   "# recorded invocation; its prerequisites are the files the recording shows it\r\n"
                   "# reads and, for C and C++ sources, the files an #include scan found.\r\n";
    if (cmake) {
        out.makefile += "cmake_minimum_required(VERSION 3.20)\r\nproject(replay NONE)\r\n";
    } else {
        out.makefile += ".SUFFIXES:\r\n\r\nall:";
        for (const auto& [invocation, rule] : rules) out.makefile += " \\\r\n\t" + make_name(rule.output);
        out.makefile += "\r\n";
    }
    for (std::size_t index = 0; index < records.size(); ++index) {
        const auto& record = records[index];
        const auto number = std::to_string(index + 1);
        if (!succeeded(record)) {
            ++out.skipped;
            continue;
        }
        const auto rule = rules.find(index);
        if (rule == rules.end())
            throw std::runtime_error("Invocation " + number + " has no known output");
        auto step = name + "." + number + ".cmd";
        out.steps.emplace_back(step, "@echo off\r\nsetlocal DisableDelayedExpansion\r\n" +
                                         invocation_lines(record, number, name, out.response_files) + "exit /b 0\r\n");
        out.makefile += cmake ? "\r\nadd_custom_command(OUTPUT " + cmake_name(utf8(rule->second.output, true)) + "\r\n  DEPENDS"
                              : "\r\n" + make_name(rule->second.output) + ":";
        std::set<std::string> listed;
        for (const auto& input : rule->second.inputs) {
            // Only files: a library found through LIB is not a prerequisite.
            std::error_code error;
            if (!producers.contains(key(input)) && !std::filesystem::is_regular_file(input, error)) continue;
            if (listed.insert(key(input)).second)
                out.makefile += cmake ? "\r\n    " + cmake_name(utf8(input, true)) : " \\\r\n\t" + make_name(input);
        }
        out.makefile += cmake ? "\r\n  COMMAND cmd /d /c " + cmake_name(utf8((directory / step))) + "\r\n  VERBATIM)\r\n"
                              : "\r\n\t@cmd /d /c " + make_name(directory / step) + "\r\n";
        ++out.rules;
    }
    if (cmake) {
        out.makefile += "\r\nadd_custom_target(replay ALL DEPENDS";
        for (const auto& [invocation, rule] : rules) out.makefile += "\r\n    " + cmake_name(utf8(rule.output, true));
        out.makefile += ")\r\n";
    }
    return out;
}
RecordedBuildMakefile recorded_build_makefile(std::string_view log, const std::filesystem::path& makefile)
{
    if (!makefile.is_absolute()) throw std::runtime_error("A replay makefile needs an absolute path");
    return replay_rules(log, makefile.parent_path(), utf8(makefile.stem()), false);
}
RecordedBuildMakefile recorded_build_cmake(std::string_view log, const std::filesystem::path& directory)
{
    return replay_rules(log, directory, "replay", true);
}
std::filesystem::path running_executable_path()
{
#ifdef _WIN32
    std::wstring buffer(32768, wchar_t{});
    const auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!length || length >= buffer.size()) throw std::runtime_error("The running executable path is unavailable");
    buffer.resize(length);
    return buffer;
#else
    return std::filesystem::read_symlink("/proc/self/exe");
#endif
}
int record_build(const RecordBuildOptions& options, std::ostream& out, std::ostream& err)
{
#ifndef _WIN32
    (void)options, (void)out, (void)err;
    throw std::runtime_error("Recording a build needs Windows");
#else
    namespace fs = std::filesystem;
    std::error_code error;
    if (!fs::is_regular_file(options.standin, error))
        throw std::runtime_error("The recording stand-in diffzilla-record.exe is not installed beside diffzilla");
    if (!options.real_tools.is_absolute() ||
        !(fs::is_regular_file(options.real_tools / "cl.exe", error) ||
          fs::is_regular_file(options.real_tools / "link.exe", error)))
        throw std::runtime_error("--real-tools must be an absolute path to a folder containing cl.exe or link.exe");
    if (!options.command.is_absolute() || !fs::is_regular_file(options.command, error))
        throw std::runtime_error("The build command must be an absolute path to a program");
    const auto log = fs::absolute(options.log);
    // Claims the name; the stand-ins append to it.
    const auto created = CreateFileW(log.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (created == INVALID_HANDLE_VALUE) throw std::runtime_error("The log must be a new file in an existing directory");
    CloseHandle(created);

    std::random_device random;
    fs::path standins;
    for (int attempt = 0; standins.empty(); ++attempt) {
        if (attempt == 16) throw std::runtime_error("No scratch directory for the stand-ins");
        auto candidate = fs::temp_directory_path() / ("diffzilla-record-" + std::to_string(random()));
        if (fs::create_directory(candidate, error)) standins = std::move(candidate);
    }
    struct Remove {
        fs::path path;
        ~Remove()
        {
            std::error_code ignored;
            fs::remove_all(path, ignored);
        }
    } remove{standins};
    // A stand-in without its real tool would hide another copy further along PATH.
    for (const auto* tool : {"cl.exe", "link.exe", "lib.exe", "ml.exe"})
        if (fs::is_regular_file(options.real_tools / tool, error)) fs::copy_file(options.standin, standins / tool);

    ProcessCommand command;
    command.executable = options.command;
    for (const auto& argument : options.arguments) command.arguments.push_back(fs::path(std::u8string(argument.begin(), argument.end())));
    command.working_directory = options.directory;
    command.output_policy = ProcessOutputPolicy::RetainTail;
    command.stdout_limit = command.stderr_limit = 64 * 1024;
    const auto path = current_process_variable(L"PATH");
    command.environment.variables = {
        {L"PATH", standins.native() + (path && !path->empty() ? L";" + *path : std::wstring{})},
        {L"DIFFZILLA_RECORD_LOG", log.native()},
        {L"DIFFZILLA_RECORD_REAL", options.real_tools.native()}};
    const auto result =
        run_process(command, {}, std::chrono::steady_clock::now() + std::chrono::hours(24), [&](const ProcessOutput& o) {
            auto& stream = o.stream == ProcessStream::Stdout ? out : err;
            stream.write(o.bytes.data(), static_cast<std::streamsize>(o.bytes.size()));
            stream.flush();
        });
    // A build that fails still finished; only one that did not run or end is an error.
    if ((result.status != ProcessStatus::Completed && result.status != ProcessStatus::Failed) || !result.exit_code)
        throw std::runtime_error(result.message.empty() ? "The build command did not complete" : result.message);
    std::size_t invocations = 0;
    std::ifstream recorded(log, std::ios::binary);
    for (std::istreambuf_iterator<char> c(recorded), end; c != end; ++c) invocations += *c == '\n';
    out << "Recorded " << invocations << " tool invocations in " << utf8(log)
        << "; the build exited with " << *result.exit_code << ".\n";
    return *result.exit_code;
#endif
}
} // namespace diffzilla::detail
