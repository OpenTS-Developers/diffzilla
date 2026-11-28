#pragma once
#include "build_gate.hpp"
#include "type_output_capture.hpp"

namespace diffzilla::build
{
struct TypeRunLimits {
    TypeInputCaptureLimits inputs;
    TypeOutputWorkspaceLimits workspace;
    TypeOutputCaptureLimits capture;
};
struct TypeRunResult {
    detail::ProcessResult process;
    std::optional<FrozenTypeOutputs> outputs;
    // Unknown when a consumed capture failed during best-effort cleanup.
    std::optional<TypeOutputCleanup> cleanup;
};
// Private explicit local operation; no CLI/service/MCP/GUI execution endpoint.
// Exact local authorization precedes gate/input/output IO. Hold exclusive
// coordination and listed-input leases from preparation through process and
// descendant cleanup, then freeze bytes under the accepted run's cancellation,
// revocation and deadline scope. Nonzero/failed runs produce no output capture.
// The declaration list is owned before callbacks. No implicit approval, compiler
// profile verification, complete dependency discovery, parser acceptance,
// publication or Current type status is supplied. Complete P6 provenance and
// frontend integration remain required; outputs must never be diffed/linked.
TypeRunResult run_listed_type_compile(const TypeCompilePlan&, LocalCommandApprovals&, const CommandApproval*,
                                      std::filesystem::path coordination_parent, std::span<const TypeDependencyFile>,
                                      std::stop_token, std::chrono::steady_clock::time_point, TypeRunLimits = {},
                                      detail::ProcessOutputObserver = {},
                                      std::function<void(const NativeTaskProgress&)> = {});
} // namespace diffzilla::build
