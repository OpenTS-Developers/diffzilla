#pragma once
#include "process_runner.hpp"
#include <span>
namespace diffzilla::detail
{
// Local command data, never project/report content. The binary representation
// preserves native code units and contains complete environment values.
class CapturedProcessEnvironment final
{
  public:
    std::span<const ProcessString> entries() const noexcept { return entries_; }
    const std::string& encoded() const noexcept { return encoded_; }

  private:
    std::vector<ProcessString> entries_;
    std::string encoded_;
    CapturedProcessEnvironment(std::vector<ProcessString> entries, std::string encoded)
        : entries_(std::move(entries)), encoded_(std::move(encoded))
    {
    }
    friend struct ProcessEnvironmentAccess;
};
inline constexpr std::size_t process_environment_snapshot_bytes =
    process_environment_characters * sizeof(ProcessString::value_type) + process_environment_variables * 8 + 64;
// Both operations publish output only on success. They grant no execution
// authority, never modify the parent, and never print environment values.
std::optional<ProcessResult> freeze_process_environment(const ProcessEnvironment&, ProcessEnvironment&,
                                                        std::stop_token = {});
std::optional<ProcessResult> read_process_environment_snapshot(std::string_view,
                                                               std::shared_ptr<const CapturedProcessEnvironment>&,
                                                               std::stop_token = {});
struct PreparedProcessEnvironment {
    bool custom = false;
    std::vector<ProcessString> entries;           // POSIX name=value strings
    std::vector<ProcessString::value_type> block; // Windows UTF-16, double NUL
};
// Pre-launch only. Output is replaced only on success. No parent environment
// mutation, shell expansion, PATH lookup or diagnostic printing of values.
std::optional<ProcessResult> prepare_process_environment(const ProcessEnvironment&, PreparedProcessEnvironment&,
                                                         std::stop_token);
} // namespace diffzilla::detail
