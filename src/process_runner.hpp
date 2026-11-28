#pragma once

#include <chrono>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::detail
{

enum class ProcessStatus { Completed, Unavailable, InvalidInput, Failed, TimedOut, Cancelled, OutputLimit };
enum class ProgramCheckFailure { None, Changed, Unavailable, InUse, ImageMismatch };
struct ProcessImageIdentity {
    std::uint64_t volume = 0;
    std::array<std::byte, 16> file{};
    bool operator==(const ProcessImageIdentity&) const = default;
};

struct ProcessResult {
    ProcessStatus status = ProcessStatus::Failed;
    std::optional<int> exit_code;
    std::string stdout_text, stderr_text, message;
    std::uint64_t stdout_discarded_bytes = 0, stderr_discarded_bytes = 0;
    ProgramCheckFailure program_check = ProgramCheckFailure::None;
};

enum class ProcessOutputPolicy { HardLimit, RetainTail };
enum class ProcessStream { Stdout, Stderr };
struct ProcessOutput {
    ProcessStream stream;
    // Valid only during the callback. Copy before passing to another thread.
    std::string_view bytes;
};
using ProcessOutputObserver = std::function<void(const ProcessOutput&)>;
using ProcessString = std::filesystem::path::string_type;
struct ProcessEnvironmentVariable {
    ProcessString name;
    // Empty value sets an empty variable; nullopt removes it.
    std::optional<ProcessString> value;
};
class CapturedProcessEnvironment;
struct ProcessEnvironment {
    bool inherit = true;
    std::vector<ProcessEnvironmentVariable> variables;
    // Optional immutable replacement base, including native Windows special
    // entries. Requires inherit=false. Overrides above are applied afterwards.
    std::shared_ptr<const CapturedProcessEnvironment> snapshot = {};
};
inline constexpr std::size_t process_environment_characters = 1024 * 1024;
inline constexpr std::size_t process_environment_variables = 4096;

struct ProcessCommand {
    std::filesystem::path executable;
    std::vector<std::filesystem::path> arguments;
    std::size_t stdout_limit = 4 * 1024 * 1024;
    std::size_t stderr_limit = 64 * 1024;
    std::optional<std::filesystem::path> working_directory;
    ProcessEnvironment environment;
    ProcessOutputPolicy output_policy = ProcessOutputPolicy::HardLimit;
    // Windows only. The complete native line, including argv[0], replaces arguments.
    std::optional<ProcessString> command_line;
};

#ifdef _WIN32
std::wstring windows_process_command_line(const ProcessCommand& command);
#endif

bool ordinary_process_file(const std::filesystem::path& path);
bool process_working_directory_supported() noexcept;

// Internal execution mechanism, not an authorization boundary or a sandbox.
// Caller supplies a trusted absolute executable and owned arguments. No shell,
// PATH lookup, stdin or project-command parsing. Child-only cwd/environment
// overrides never change parent process state. Defaults preserve inheritance.
// Inputs are sealed before output callbacks. Callback exceptions propagate
// after descendant cleanup. Tail retention does not turn log volume into a
// build failure; discarded-byte counters describe observed bytes omitted.
// Hard-limit failure, cancellation and root exit terminate descendants.
// One absolute deadline can cover several calls.
ProcessResult run_process(const ProcessCommand& command, std::stop_token stop,
                          std::chrono::steady_clock::time_point deadline, ProcessOutputObserver observer = {},
                          std::optional<ProcessImageIdentity> expected_image = {});

} // namespace diffzilla::detail
