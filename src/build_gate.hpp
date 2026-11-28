#pragma once
#include "diffzilla/task.hpp"
#include <filesystem>
#include <memory>
#include <optional>

namespace diffzilla::build
{
enum class BuildGateMode { RealBuild, TypeBuild };
// The machine-local default used by both GUI and command-line builds.
std::filesystem::path default_coordination_directory();
struct BuildGateData;
class BuildGateLease
{
  public:
    ~BuildGateLease();
    BuildGateLease(BuildGateLease&&) noexcept;
    BuildGateLease& operator=(BuildGateLease&&) noexcept;
    BuildGateLease(const BuildGateLease&) = delete;
    BuildGateLease& operator=(const BuildGateLease&) = delete;
    bool owns_lock() const noexcept;
    BuildGateMode mode() const noexcept;

  private:
    std::unique_ptr<BuildGateData> data_;
    explicit BuildGateLease(std::unique_ptr<BuildGateData>) noexcept;
    friend std::optional<BuildGateLease> try_acquire_build_gate(std::filesystem::path, BuildGateMode,
                                                                const NativeTaskControl*);
};
// Machine-local coordination only. The existing ordinary parent contains the
// persistent empty all-builds-v1.gate file. Never unlink/replace that file:
// participants must keep using the same object. Real builds share; type builds
// exclude every other participant. Returns nullopt immediately when busy.
// Refuses reparse/symlink components, invalid modes and nonempty/nonregular
// gate files. Cancellation and observer failures release acquired locks.
// Hold through process/descendant cleanup. Closing/termination releases locks;
// no PID file or stale-owner deletion is used. Windows pins the namespace;
// POSIX flock is advisory and cooperating participants must preserve the path.
// No command approval, process launch, dependency/resource proof or protection
// against external builds/writers is supplied. The caller owns the local path.
std::optional<BuildGateLease> try_acquire_build_gate(std::filesystem::path private_parent, BuildGateMode,
                                                     const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
