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
// Explicit navigation from an owned absolute command cwd. Windows uses DOS
// lexical dot normalization; relative roots, devices, streams and URLs refuse.
std::filesystem::path diagnostic_source_path(const std::filesystem::path& cwd, std::string_view origin);
// Current text, not the compiler's earlier input. Explicit worker-only IO, at
// most 2 MiB, regular disk files only. No shell, association or execution.
std::string read_diagnostic_source(const std::filesystem::path&, std::stop_token = {});
} // namespace diffzilla::build
