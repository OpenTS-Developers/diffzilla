#pragma once
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
namespace diffzilla::build
{
enum class DiagnosticSeverity { Error, Warning, Note };
struct CompilerDiagnostic {
    DiagnosticSeverity severity;
    std::string origin, code, message;
    std::optional<std::uint32_t> line, column;
};
// Bounded presentation parsing only; no filesystem access or compiler proof.
// Text is UTF-8 after decoding the command's output stream.
std::optional<CompilerDiagnostic> parse_msvc_diagnostic(std::string_view);
// The same for Watcom's compilers, linker and other tools, and for Turbo Assembler. A message about no file has an
// empty origin.
std::optional<CompilerDiagnostic> parse_watcom_diagnostic(std::string_view);
std::optional<CompilerDiagnostic> parse_tasm_diagnostic(std::string_view);
// The first of the three that can read the line.
std::optional<CompilerDiagnostic> parse_diagnostic(std::string_view);
// Explicit navigation from an owned absolute command cwd. Windows uses DOS
// lexical dot normalization; relative roots, devices, streams and URLs refuse.
std::filesystem::path diagnostic_source_path(const std::filesystem::path& cwd, std::string_view origin);
// Current text, not the compiler's earlier input. Explicit worker-only IO, at
// most 2 MiB, regular disk files only. No shell, association or execution.
std::string read_diagnostic_source(const std::filesystem::path&, std::stop_token = {});
// The checks read_diagnostic_source makes on a path, without reading it: an absolute local path with a source
// file extension. Throws std::invalid_argument with the reason.
void check_source_path(const std::filesystem::path&);
// The line without the node number MSBuild -m puts in front of it, "1>unit.cpp(10): error C2065: ...".
std::string_view without_node_number(std::string_view);
// A line of build output to show when no line reads as a compiler error: it has the word "error" on its own with a
// message after it, as in "error: ...", "error MSB3073: ..." or make's "Error 2" at the end. A count ("0 error",
// "no error"), the plural, a file or folder name such as error.cpp and words such as "error handling" are not.
bool looks_like_error_line(std::string_view);
} // namespace diffzilla::build
