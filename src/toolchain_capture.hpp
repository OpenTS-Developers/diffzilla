#pragma once
#include "process_runner.hpp"
#include <chrono>
#include <stop_token>
namespace diffzilla::detail
{
// One variable the vendor script left different from the base environment.
// A removed variable has no value. Names keep the script's spelling.
struct CapturedScriptVariable {
    std::string name;
    std::optional<std::string> value;
};
struct CapturedScriptEnvironment {
    std::filesystem::path script;
    std::string arguments;
    // What the script printed before the variables were listed, for review.
    std::string script_output;
    std::optional<int> exit_code;
    std::vector<CapturedScriptVariable> variables; // Sorted by upper-case name.
};
// Option 2 of the plan's environment handling: runs the script once through
// cmd.exe (Windows only), as "call SCRIPT ARGUMENTS" followed by "set", and once
// without the call over the same base environment, and reports what changed.
// This runs a shell and the script; callers make it an explicit opt-in.
// The script must be an absolute .bat or .cmd path; the path and arguments must be
// printable ASCII without % " ^ & | < >. Captured values must be ASCII, since
// cmd lists them in the console code page. Refusals throw std::runtime_error.
CapturedScriptEnvironment capture_script_environment(const std::filesystem::path& script,
                                                     std::string_view arguments, const ProcessEnvironment& base,
                                                     std::stop_token stop,
                                                     std::chrono::steady_clock::time_point deadline);
// Overrides that reproduce the capture over the same base environment.
std::vector<ProcessEnvironmentVariable> captured_environment_overrides(const CapturedScriptEnvironment&);
} // namespace diffzilla::detail
