#include "toolchain_capture.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <map>
#include <random>
#include <stdexcept>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif
namespace diffzilla::detail
{
namespace
{
namespace fs = std::filesystem;
bool plain_ascii(std::string_view text) noexcept
{
    return std::ranges::all_of(text, [](char c) {
        return c >= 0x20 && c < 0x7f && c != '%' && c != '"' && c != '^' && c != '&' && c != '|' && c != '<' &&
               c != '>';
    });
}
std::string upper(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::toupper(c)); });
    return text;
}
// Removes its directory and the wrapper scripts in it on every exit path.
struct ScratchDirectory {
    fs::path path;
    ~ScratchDirectory()
    {
        std::error_code ignored;
        if (!path.empty()) fs::remove_all(path, ignored);
    }
};
struct Listing {
    std::string before;
    std::optional<int> exit_code;
    std::map<std::string, std::pair<std::string, std::string>> variables; // Upper name -> (name, value).
};
Listing parse(const std::string& text, const std::string& marker)
{
    const auto at = text.rfind(marker + ' ');
    if (at == std::string::npos || (at && text[at - 1] != '\n'))
        throw std::runtime_error("The script ended the shell before its variables were listed");
    Listing out;
    out.before = text.substr(0, at);
    auto line_end = text.find('\n', at);
    if (line_end == std::string::npos) line_end = text.size();
    auto status = text.substr(at + marker.size() + 1, line_end - at - marker.size() - 1);
    if (!status.empty() && status.back() == '\r') status.pop_back();
    try {
        std::size_t used = 0;
        out.exit_code = std::stoi(status, &used);
        if (used != status.size()) out.exit_code.reset();
    } catch (const std::exception&) {
    }
    for (auto begin = line_end + 1; begin < text.size();) {
        auto end = text.find('\n', begin);
        if (end == std::string::npos) end = text.size();
        auto line = text.substr(begin, end - begin);
        begin = end + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const auto equals = line.find('=', 1);
        if (equals == std::string::npos) throw std::runtime_error("The shell listed a variable without a value");
        auto name = line.substr(0, equals);
        auto key = upper(name);
        out.variables[std::move(key)] = {std::move(name), line.substr(equals + 1)};
    }
    return out;
}
} // namespace
CapturedScriptEnvironment capture_script_environment(const fs::path& script, std::string_view arguments,
                                                     const ProcessEnvironment& base, std::stop_token stop,
                                                     std::chrono::steady_clock::time_point deadline)
{
#ifndef _WIN32
    (void)script, (void)arguments, (void)base, (void)stop, (void)deadline;
    throw std::runtime_error("Reading the environment from a toolchain script requires Windows cmd.exe");
#else
    const auto script_text = script.u8string();
    const std::string script_ascii(script_text.begin(), script_text.end());
    if (!script.is_absolute() || !plain_ascii(script_ascii))
        throw std::runtime_error("The toolchain script needs an absolute printable-ASCII path without % \" ^ & | < >");
    auto extension = upper(script.extension().string());
    if (extension != ".BAT" && extension != ".CMD")
        throw std::runtime_error("The toolchain script must be a .bat or .cmd file");
    std::error_code error;
    if (!fs::is_regular_file(script, error)) throw std::runtime_error("The toolchain script is not a file");
    if (!plain_ascii(arguments) || arguments.size() > 1024)
        throw std::runtime_error("Script arguments must be printable ASCII without % \" ^ & | < >");
    wchar_t system[MAX_PATH];
    const auto length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH) throw std::runtime_error("The Windows system directory is unavailable");
    const auto shell = fs::path(std::wstring(system, length)) / L"cmd.exe";

    std::random_device random;
    constexpr std::string_view marker_prefix = "DIFFZILLA-ENVIRONMENT-";
    std::string marker(marker_prefix);
    for (int n = 0; n < 4; ++n) {
        char part[9];
        std::snprintf(part, sizeof part, "%08x", unsigned(random()));
        marker += part;
    }
    ScratchDirectory scratch;
    for (int attempt = 0; scratch.path.empty(); ++attempt) {
        if (attempt == 16) throw std::runtime_error("No scratch directory for the script wrapper");
        auto candidate = fs::temp_directory_path() / ("diffzilla-env-" + marker.substr(marker_prefix.size(), 8) + std::to_string(attempt));
        if (fs::create_directory(candidate, error)) scratch.path = std::move(candidate);
    }
    const auto run = [&](const char* file, const std::string& call) {
        const auto wrapper = scratch.path / file;
        {
            std::ofstream out(wrapper, std::ios::binary);
            out << "@echo off\r\n" << call << "echo " << marker << " %ERRORLEVEL%\r\nset\r\n";
            if (!out.flush()) throw std::runtime_error("The script wrapper could not be written");
        }
        ProcessCommand command;
        command.executable = shell;
        command.arguments = {L"/d", L"/c", wrapper};
        command.environment = base;
        command.stdout_limit = 2 * 1024 * 1024;
        const auto result = run_process(command, stop, deadline);
        if (result.status != ProcessStatus::Completed)
            throw std::runtime_error(result.message.empty() ? "The shell did not complete" : result.message);
        return parse(result.stdout_text, marker);
    };
    const auto before = run("base.cmd", "");
    const auto after = run("capture.cmd", "call \"" + script_ascii + "\" " + std::string(arguments) + "\r\n");

    CapturedScriptEnvironment out;
    out.script = script;
    out.arguments = arguments;
    // The script's own output is kept for reading only, so a long one is shortened, and says so.
    out.script_output = after.before.substr(0, 64 * 1024);
    if (after.before.size() > out.script_output.size())
        out.script_output += "\n[" + std::to_string(after.before.size() - 64 * 1024) + " more output bytes omitted]";
    out.exit_code = after.exit_code;
    for (const auto& [key, entry] : after.variables) {
        const auto found = before.variables.find(key);
        if (found != before.variables.end() && found->second.second == entry.second) continue;
        if (!std::ranges::all_of(entry.second, [](unsigned char c) { return c < 0x80; }))
            throw std::runtime_error("Environment variable " + entry.first + " is not ASCII");
        out.variables.push_back({entry.first, entry.second});
    }
    for (const auto& [key, entry] : before.variables)
        if (!after.variables.contains(key)) out.variables.push_back({entry.first, std::nullopt});
    std::ranges::sort(out.variables, {}, [](const CapturedScriptVariable& v) { return upper(v.name); });
    return out;
#endif
}
std::vector<ProcessEnvironmentVariable> captured_environment_overrides(const CapturedScriptEnvironment& captured)
{
    std::vector<ProcessEnvironmentVariable> out;
    for (const auto& v : captured.variables)
        out.push_back({fs::path(v.name).native(),
                       v.value ? std::optional<ProcessString>(fs::path(*v.value).native()) : std::nullopt});
    return out;
}
} // namespace diffzilla::detail
