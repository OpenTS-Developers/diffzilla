#pragma once
#include "build_settings.hpp"
namespace diffzilla::build
{
struct UnitCommandPaths {
    ResolvedBuildUnit unit;
    std::filesystem::path project_root, program, working_directory;
};
struct UnitCommandBindingData;
class UnitCommandBinding
{
  public:
    UnitCommandBinding(const UnitCommandBinding&) = default;
    UnitCommandBinding& operator=(const UnitCommandBinding&) = default;
    const UnitCommandPaths& paths() const noexcept;
    const std::string& input_key() const noexcept;
    const std::string& command_fingerprint() const noexcept;
    const std::string& fingerprint() const noexcept;
    const std::string& encoded() const noexcept;

  private:
    std::shared_ptr<const UnitCommandBindingData> data_;
    explicit UnitCommandBinding(std::shared_ptr<const UnitCommandBindingData>);
    friend UnitCommandBinding bind_unit_command(const DiffConfiguration&, std::filesystem::path, SharedBuildUnit,
                                                const CommandProposal&, const NativeTaskControl*);
    friend UnitCommandBinding restore_unit_command_binding(std::string_view, const CommandProposal&,
                                                           const NativeTaskControl*);
};
// Explicit worker metadata IO, never approval/execution. Requires a complete
// frozen environment and a known unit object location. No flags are rewritten.
UnitCommandBinding bind_unit_command(const DiffConfiguration&, std::filesystem::path project_root, SharedBuildUnit,
                                     const CommandProposal&, const NativeTaskControl* = nullptr);
// Bounded native local data. No path/environment IO and no approval restoration.
UnitCommandBinding restore_unit_command_binding(std::string_view, const CommandProposal&,
                                                const NativeTaskControl* = nullptr);
// Recompute the current metadata/path tuple before launch. A mismatch requires
// another review. Does not pin filesystem objects or authorize execution.
void validate_unit_command_binding(const UnitCommandBinding&, const DiffConfiguration&,
                                   std::filesystem::path project_root, SharedBuildUnit, const CommandProposal&,
                                   const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
