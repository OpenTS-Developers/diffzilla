#pragma once
#include "build_command.hpp"
#include "diffzilla/task.hpp"
#include <span>

namespace diffzilla::build
{
struct CompileRecord {
    std::size_t index = 0;
    std::string directory, source;
    std::optional<std::string> output;
    std::vector<std::string> arguments;
    std::optional<std::string> command;
    bool response_files = false;
};
struct CompileDatabaseData;
class CompileDatabase
{
  public:
    CompileDatabase(const CompileDatabase&) = default;
    CompileDatabase& operator=(const CompileDatabase&) = default;
    std::span<const CompileRecord> records() const noexcept;
    const std::string& sha256() const noexcept;

  private:
    std::shared_ptr<const CompileDatabaseData> data_;
    explicit CompileDatabase(std::shared_ptr<const CompileDatabaseData>);
    friend CompileDatabase parse_compile_database(std::string_view, const NativeTaskControl*);
};
// Import only: no disk reads, environment capture, shell parsing or execution.
// Multiple configurations for one source remain distinct records.
CompileDatabase parse_compile_database(std::string_view, const NativeTaskControl* = nullptr);
// Decodes a command string as a Windows process command line, the way the
// CRT and CommandLineToArgvW split it, without a shell: the program name ends
// at its closing quote or at whitespace, and later arguments follow the
// backslash and quote rules. Refuses what is not portable across CRT versions
// or would need a shell: a doubled quote inside quotes, & | < > ^ outside
// quotes, control characters and an empty program.
std::vector<std::string> decode_command_line(std::string_view);
// The standard database has no environment. The caller must supply an explicit
// local environment policy and resolve a bare executable for deliberate review.
// A command string replays through decode_command_line. Uncaptured response
// files are refused for replay.
CommandProposal compile_record_proposal(const CompileRecord&, std::filesystem::path project_root,
                                        detail::ProcessEnvironment local_environment,
                                        std::optional<std::filesystem::path> resolved_executable = {},
                                        std::stop_token = {});
std::filesystem::path compile_record_source(const CompileRecord&);
std::optional<std::filesystem::path> compile_record_output(const CompileRecord&);
} // namespace diffzilla::build
