#pragma once
#include "process_runner.hpp"
#include <functional>
#include <string_view>
namespace diffzilla::detail
{
enum class ToolchainEnvironmentProfile { Msvc5, Msvc6, Watcom105, Watcom106 };
std::optional<ToolchainEnvironmentProfile> toolchain_environment_profile(std::string_view) noexcept;
std::string_view toolchain_environment_profile_name(ToolchainEnvironmentProfile) noexcept;
struct DerivedEnvironmentEntry {
    std::filesystem::path path;
    bool exists = false; // An existing directory when derived; shown for review only.
};
// One variable as the profile's setup script leaves it. A list joins entries
// with ';' and, when the script appends %NAME%, the inherited value (empty when
// unset, which leaves the script's trailing ';'). A removed variable has neither.
struct DerivedEnvironmentVariable {
    std::string name;
    std::vector<DerivedEnvironmentEntry> entries;
    bool append_inherited = false, removed = false;
};
struct DerivedToolchainEnvironment {
    ToolchainEnvironmentProfile profile = ToolchainEnvironmentProfile::Msvc6;
    std::filesystem::path root;
    // msvc6: the shipped VCVARS32.BAT (Windows NT branch); msvc5: the
    // DEVSTUDIO media layout, not a verified script; Watcom: the folders of the
    // installation, which has no setup script.
    std::string_view source;
    std::vector<DerivedEnvironmentVariable> variables;
};
// Pure path arithmetic plus existence checks. Runs no script, shell or tool and
// reads no environment. root is the install directory: "Microsoft Visual
// Studio" (Common, VC98) for msvc6, DEVSTUDIO (SharedIDE, VC) for msvc5, the
// folder with binnt and h for Watcom. It must be absolute and contain the
// profile's compiler.
// Refusals throw std::runtime_error.
DerivedToolchainEnvironment derive_toolchain_environment(ToolchainEnvironmentProfile,
                                                         const std::filesystem::path& root);
// Refuses an install root that the tools of the profile can't use, whether it exists or not.
void check_toolchain_root(ToolchainEnvironmentProfile, const std::filesystem::path& root);
// The same variables by path arithmetic alone: no file is checked and every exists flag is false.
DerivedToolchainEnvironment toolchain_environment_layout(ToolchainEnvironmentProfile,
                                                         const std::filesystem::path& root);
using InheritedEnvironment = std::function<std::optional<ProcessString>(const ProcessString& name)>;
// Inherited values of the current process, read on each call.
std::optional<ProcessString> current_process_variable(const ProcessString& name);
// Final overrides for a ProcessEnvironment, computed once against inherited.
std::vector<ProcessEnvironmentVariable> resolve_toolchain_environment(const DerivedToolchainEnvironment&,
                                                                      const InheritedEnvironment&);
} // namespace diffzilla::detail
