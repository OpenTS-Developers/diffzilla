#pragma once
#include "json.hpp"
#include <filesystem>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>
namespace diffzilla::detail
{
// Splits text by the Microsoft C runtime argument rules: whitespace separates,
// double quotes group, 2n backslashes before a quote give n backslashes and a
// quote toggle, 2n+1 give n backslashes and a literal quote. Response files and
// the CL/LINK variables use this too.
std::vector<std::string> split_msvc_arguments(std::string_view);
// Converts a diffzilla.tool-invocation log (one JSON record per line) into
// "compile_commands" (standard compile database entries, one per cl or ml source),
// "links" and "archives" (link and lib lines in order with their expanded
// arguments and inputs) and "skipped" (invocations that cannot become records,
// with the reason). CL, LINK and ML are placed before the command line and _CL_,
// _LINK_ and _ML_ after it, as the tools do,
// and captured response files are expanded in place. Refusals throw
// std::runtime_error.
nlohmann::json recorded_build(std::string_view log);
struct RecordedBuildScript {
    std::string script;
    // Captured response files in the order the script uses them: the file name,
    // to be written beside the script, and its bytes.
    std::vector<std::pair<std::string, std::string>> response_files;
    std::size_t replayed = 0, skipped = 0;
};
// A Windows batch file that replays a log's successful invocations in order: each
// runs its recorded real tool in its recorded directory, with its recorded
// variables and its unchanged command line, and the script stops at the first
// failure. Captured response files are written beside the script, named after it
// (name.INVOCATION.N.rsp), and the command line refers to them instead. Failed
// invocations are listed as comments. Refusals throw std::runtime_error: an
// uncaptured response file, or text that a batch file cannot carry unchanged.
RecordedBuildScript recorded_build_script(std::string_view log, std::string_view name);
struct RecordedBuildMakefile {
    // The makefile, or the CMakeLists.txt text.
    std::string makefile;
    // Step scripts and captured response files, to be written beside it.
    std::vector<std::pair<std::string, std::string>> steps, response_files;
    std::size_t rules = 0, skipped = 0, scanned_files = 0;
};
// An NMAKE makefile with one rule per successful invocation of a log, so that
// NMAKE reruns only what is out of date. A rule's target is the invocation's
// output and its prerequisites are the files the recording shows it reads: the
// source of a compile, with the files a conservative #include scan finds for C
// and C++ (MASM includes are not scanned), and the existing or built inputs of
// a lib or link line. Each rule runs a step script (name.INVOCATION.cmd) that
// does what the replay script does for that invocation. Refusals throw
// std::runtime_error: those of recorded_build_script, an invocation with no
// known output or several outputs, and two invocations building one file.
RecordedBuildMakefile recorded_build_makefile(std::string_view log, const std::filesystem::path& makefile);
// The same rules as a CMakeLists.txt for the absolute directory, with one
// add_custom_command per invocation and a "replay" target that builds every
// output; the steps are replay.INVOCATION.cmd. It also refuses a path holding a
// ';', which a CMake list would split.
RecordedBuildMakefile recorded_build_cmake(std::string_view log, const std::filesystem::path& directory);
// The running executable, for locating tools installed beside it.
std::filesystem::path running_executable_path();
struct RecordBuildOptions {
    std::filesystem::path standin, real_tools, log, command;
    std::vector<std::string> arguments;
    std::optional<std::filesystem::path> directory;
};
// Runs one build command with the recording stand-in first on PATH as each of
// cl.exe, link.exe, lib.exe and ml.exe found in real_tools, over the inherited environment, streaming the build's output to out
// and err. The log must not exist yet; it is created empty first. Returns the
// build's exit status. Refusals throw std::runtime_error.
int record_build(const RecordBuildOptions&, std::ostream& out, std::ostream& err);
} // namespace diffzilla::detail
