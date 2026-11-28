#include "type_compile_run.hpp"
#include <stdexcept>

namespace diffzilla::build
{
namespace
{
struct Expired {
};
void need(bool v, const char* why)
{
    if (!v)
        throw std::invalid_argument(why);
}
} // namespace
TypeRunResult run_listed_type_compile(const TypeCompilePlan& public_plan, LocalCommandApprovals& approvals,
                                      const CommandApproval* grant, std::filesystem::path coordination_parent,
                                      std::span<const TypeDependencyFile> extra, std::stop_token stop,
                                      std::chrono::steady_clock::time_point deadline, TypeRunLimits limits,
                                      detail::ProcessOutputObserver output,
                                      std::function<void(const NativeTaskProgress&)> progress)
{
    const auto plan = public_plan;
    // Bound/copy declarations before any callback can mutate the caller's list.
    need(extra.size() <= 8192, "Type-run input declaration count exceeded");
    std::size_t declared = 0;
    std::vector<TypeDependencyFile> owned;
    owned.reserve(extra.size());
    for (const auto& item : extra) {
        need(item.path.native().size() <= 32767, "Type-run input path length exceeded");
        const auto charge = sizeof(TypeDependencyFile) * 4 + item.path.native().size() * 8 + 256;
        need(declared <= 64 * 1024 * 1024 && charge <= 64 * 1024 * 1024 - declared,
             "Type-run declaration memory limit exceeded");
        declared += charge;
        owned.push_back(item);
    }
    TypeRunResult result;
    // Reverse destruction keeps exclusion until workspace and inputs are done.
    std::optional<BuildGateLease> exclusive;
    std::optional<TypeInputLease> inputs;
    std::optional<TypeOutputWorkspace> workspace;
    bool consumed = false, callback_failed = false;
    const auto cleanup = [&] {
        if (workspace && !consumed)
            result.cleanup = workspace->cleanup();
    };
    const auto with_control = [&](std::stop_token accepted, auto until,
                                  auto action) -> std::optional<detail::ProcessResult> {
        NativeTaskControl control{accepted};
        control.progress = [&](const NativeTaskProgress& p) {
            if (std::chrono::steady_clock::now() >= until)
                throw Expired{};
            try {
                if (progress)
                    progress(p);
            } catch (...) {
                callback_failed = true;
                throw;
            }
            if (std::chrono::steady_clock::now() >= until)
                throw Expired{};
        };
        try {
            detail::task_progress(&control, "type-run-phase", 0, 1);
            action(control);
            detail::task_progress(&control, "type-run-phase", 1, 1);
            return {};
        } catch (const TaskCancelled&) {
            if (callback_failed)
                throw;
            detail::ProcessResult failure;
            failure.status = detail::ProcessStatus::Cancelled;
            failure.message = "The type build or its input or output read was cancelled";
            cleanup();
            return failure;
        } catch (const Expired&) {
            detail::ProcessResult failure;
            failure.status = detail::ProcessStatus::TimedOut;
            failure.message = "The type build timed out while preparing or reading files";
            cleanup();
            return failure;
        } catch (const std::invalid_argument& error) {
            if (callback_failed)
                throw;
            detail::ProcessResult failure;
            failure.status = detail::ProcessStatus::InvalidInput;
            failure.message = error.what();
            cleanup();
            return failure;
        }
    };
    try {
        result.process = approvals.run(
            plan.command(), grant, stop, deadline, std::move(output),
            [&](std::stop_token accepted, auto until) {
                return with_control(accepted, until, [&](const NativeTaskControl& control) {
                    exclusive = try_acquire_build_gate(coordination_parent, BuildGateMode::TypeBuild, &control);
                    need(exclusive.has_value(),
                         "Another application build is running; type build requires exclusive access");
                    inputs.emplace(capture_listed_type_inputs(plan, owned, limits.inputs, &control));
                    workspace.emplace(create_type_output_workspace(plan, limits.workspace, &control));
                });
            },
            [&](const detail::ProcessResult& process, std::stop_token accepted,
                auto until) -> std::optional<detail::ProcessResult> {
                if (process.status != detail::ProcessStatus::Completed || process.exit_code != 0) {
                    cleanup();
                    return {};
                }
                auto failure = with_control(accepted, until, [&](const NativeTaskControl& control) {
                    need(exclusive && exclusive->owns_lock() && inputs && workspace && workspace->active(),
                         "Type run lost its preparation leases");
                    consumed = true;
                    auto captured =
                        freeze_type_outputs(std::move(*workspace), inputs->snapshot(), limits.capture, &control);
                    result.cleanup = captured.cleanup();
                    result.outputs = std::move(captured);
                });
                if (failure) {
                    result.outputs.reset();
                    failure->exit_code = process.exit_code;
                    failure->stdout_text = process.stdout_text;
                    failure->stderr_text = process.stderr_text;
                    failure->stdout_discarded_bytes = process.stdout_discarded_bytes;
                    failure->stderr_discarded_bytes = process.stderr_discarded_bytes;
                    return failure;
                }
                if (result.cleanup && !result.cleanup->complete()) {
                    auto failed_cleanup = process;
                    failed_cleanup.status = detail::ProcessStatus::Failed;
                    failed_cleanup.message = "The type output was read. Check the temporary files that could not be removed";
                    return failed_cleanup;
                }
                return {};
            });
        cleanup();
        return result;
    } catch (...) {
        cleanup();
        throw;
    }
}
} // namespace diffzilla::build
