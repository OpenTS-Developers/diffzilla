#pragma once
#include "diffzilla/project.hpp"
#include <atomic>

namespace diffzilla::detail {
// The invocation owns this ledger. Work totals never reset. Retained totals leave
// only when a retained proof is replaced and no one still holds the old one.
// Temporary staging reservations can leave only after their owners are destroyed.
class SwitchProofLimit : public ExportLimitError {
public:
    explicit SwitchProofLimit(std::string_view message) : ExportLimitError(std::string(message)) {}
};
struct SwitchProofReuseState;
struct SwitchProofBudget {
    const NativeTaskControl* control = nullptr;
    std::size_t steps = 0, owner_steps = 0, staging = 0, retained = 0, staging_peak = 0;
    // The part of `steps` charged inside ScopedSwitchProofStartup, to no owner.
    std::size_t shared_steps = 0;
    // An invocation may lower admission; the native ceiling still applies.
    std::size_t staging_limit = 128u * 1024 * 1024;
    // The indexes a proof builds over the whole model are needed once per invocation, so the aggregate
    // work and the staging ceiling grow with the model. The owner limit is for one owner's own proof.
    std::size_t aggregate_step_limit = 16777216, staging_ceiling = 128u * 1024 * 1024;
    void admit_model(std::size_t rows) noexcept {
        // Sorting the model's rows charges a step per comparison, so allow n log n of it.
        std::size_t log2 = 1;
        while ((std::size_t{1} << log2) < rows && log2 < 63) ++log2;
        const auto work = std::size_t{16777216} + rows * (4 * log2 + 32), bytes = std::size_t{128u * 1024 * 1024} + 128 * rows;
        if (work > aggregate_step_limit) aggregate_step_limit = work;
        if (bytes > staging_ceiling) {
            // An admission an invocation lowered on purpose stays lowered.
            if (staging_limit >= staging_ceiling) staging_limit = bytes;
            staging_ceiling = bytes;
        }
    }
    std::size_t staging_admission() const noexcept { return staging_limit < staging_ceiling ? staging_limit : staging_ceiling; }
    std::size_t reuse_hits = 0, reuse_misses = 0, reuse_upgrades = 0, reuse_before = 0, reuse_post = 0, key_builds = 0;
    std::shared_ptr<SwitchProofReuseState> reuse;
    std::atomic<const void*> active_scope{nullptr};
    // Inside ScopedSwitchProofStartup: work on behalf of every owner, charged to the
    // aggregate only. The owner limit applies to each owner's own proof as ever.
    bool shared_startup = false;
    void step(std::size_t count = 1);
    void memory(std::size_t count, bool result = false);
};
// Use only around a complete subroutine whose escaping values are charged to
// retained memory. Its indexes, parsed intermediates and other staging owners
// must be destroyed before this scope ends, including during exception unwind.
class ScopedSwitchProofStaging {
public:
    explicit ScopedSwitchProofStaging(SwitchProofBudget& budget) : budget_(budget), initial_(budget.staging) {}
    ~ScopedSwitchProofStaging() { budget_.staging = initial_; }
    ScopedSwitchProofStaging(const ScopedSwitchProofStaging&) = delete;
    ScopedSwitchProofStaging& operator=(const ScopedSwitchProofStaging&) = delete;
private:
    SwitchProofBudget& budget_;
    std::size_t initial_;
};
// Builds what a whole pass shares. Never around an owner's own relation or proof.
class ScopedSwitchProofStartup {
public:
    explicit ScopedSwitchProofStartup(SwitchProofBudget& budget) : budget_(budget), previous_(budget.shared_startup) { budget.shared_startup = true; }
    ~ScopedSwitchProofStartup() { budget_.shared_startup = previous_; }
    ScopedSwitchProofStartup(const ScopedSwitchProofStartup&) = delete;
    ScopedSwitchProofStartup& operator=(const ScopedSwitchProofStartup&) = delete;
private:
    SwitchProofBudget& budget_;
    bool previous_;
};
struct SwitchProofPhase {
    std::string_view phase;
    std::size_t steps, owner_steps, staging, retained;
    std::size_t hits, misses, upgrades, before_reused, post_reused, key_builds;
    std::size_t staging_peak;
};
// Private test receipt observer, never an RPC parameter or validation switch.
class ScopedSwitchProofTrace {
public:
    explicit ScopedSwitchProofTrace(std::function<void(const SwitchProofPhase&)>);
    ~ScopedSwitchProofTrace();
    ScopedSwitchProofTrace(const ScopedSwitchProofTrace&) = delete;
    ScopedSwitchProofTrace& operator=(const ScopedSwitchProofTrace&) = delete;
private:
    std::function<void(const SwitchProofPhase&)> callback_;
    const std::function<void(const SwitchProofPhase&)>* previous_;
};
void switch_proof_phase(const SwitchProofBudget&, std::string_view);
// Synchronous invocation scope only: validation, preparation and final adoption
// share one ledger without changing any public proof entry point.
class ScopedSwitchProofBudget {
public:
    explicit ScopedSwitchProofBudget(SwitchProofBudget&);
    ~ScopedSwitchProofBudget();
    ScopedSwitchProofBudget(const ScopedSwitchProofBudget&) = delete;
    ScopedSwitchProofBudget& operator=(const ScopedSwitchProofBudget&) = delete;
private:
    SwitchProofBudget* previous_;
    SwitchProofBudget* budget_;
};
bool switch_proof_budget_active(const SwitchProofBudget&);
// Internal validators with no explicit control inherit the invocation's control;
// an explicit different control cannot replace it.
SwitchProofBudget& acquire_switch_proof_budget(SwitchProofBudget& local, const NativeTaskControl*);
} // namespace diffzilla::detail
