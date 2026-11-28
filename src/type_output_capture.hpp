#pragma once
#include "type_input_capture.hpp"
#include "type_output_workspace.hpp"

namespace diffzilla::build
{
struct CapturedTypeOutput {
    CompileResourceKind kind;
    std::filesystem::path path;
    std::string physical_identity, sha256;
    std::uint64_t last_write = 0;
    std::vector<std::byte> bytes;
};
struct TypeOutputCaptureLimits {
    std::uint64_t file_bytes = 64 * 1024 * 1024, output_bytes = 64 * 1024 * 1024;
    std::size_t retained_bytes = 128 * 1024 * 1024;
};
struct FrozenTypeOutputsData;
class FrozenTypeOutputs
{
  public:
    FrozenTypeOutputs(const FrozenTypeOutputs&) = default;
    FrozenTypeOutputs& operator=(const FrozenTypeOutputs&) = default;
    const std::string& plan_fingerprint() const noexcept;
    const std::string& command_fingerprint() const noexcept;
    const std::string& fingerprint() const noexcept;
    const TypeInputSnapshot& listed_inputs() const noexcept;
    std::span<const CapturedTypeOutput> files() const noexcept;
    const TypeOutputCleanup& cleanup() const noexcept;
    std::size_t retained_bytes() const noexcept;
    // A byte capture does not establish a complete dependency graph, successful
    // execution, compiler identity/profile correspondence or current freshness.
    bool freshness_checked() const noexcept { return false; }

  private:
    std::shared_ptr<const FrozenTypeOutputsData> data_;
    explicit FrozenTypeOutputs(std::shared_ptr<const FrozenTypeOutputsData>);
    friend FrozenTypeOutputs freeze_type_outputs(TypeOutputWorkspace, TypeInputSnapshot, TypeOutputCaptureLimits,
                                                 const NativeTaskControl*);
};
// Explicit post-process worker IO. Consumes the workspace even on refusal.
// Caller must have finished process/descendant cleanup and must retain its
// exclusive build/input leases. Input snapshot must bind the same plan.
// Opens retained original objects with read-only sharing, rejects extra aliases
// and writers, checks identities/locations, and copies bounded bytes before
// cleaning up the workspace. Callbacks cannot replace the owned workspace or
// snapshot. Returns no partial capture on cancellation/refusal. Copies survive
// cleanup and later input/output changes. Cleanup status is retained separately.
// This binds listed observations, not proof those inputs were consumed. No
// compiler launch, approval, complete provenance, parser acceptance, publication
// or diff/link input is supplied. Finished types remain hypotheses.
FrozenTypeOutputs freeze_type_outputs(TypeOutputWorkspace, TypeInputSnapshot, TypeOutputCaptureLimits = {},
                                      const NativeTaskControl* = nullptr);
} // namespace diffzilla::build
