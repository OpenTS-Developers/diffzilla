#pragma once

#include <QObject>
#include <QThread>
#include <chrono>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>

namespace diffzilla::gui {

// Owned on the GUI thread. One executing task and one replaceable pending task;
// work runs off-thread, completions run on the owner thread. Work must cooperate
// with stop and must not access GUI state. Destruction stops/joins work and
// discards callbacks. Replaced pending tasks complete with TaskCancelled.
class LatestTaskRunner final {
public:
    using Work = std::function<void(std::stop_token)>;
    // Context lives on the worker and owns any worker-only QObject facilities.
    // Children are destroyed there after work stops, before destruction returns.
    using ContextWork = std::function<void(std::stop_token, QObject&)>;
    using Completion = std::function<void(std::exception_ptr, std::chrono::steady_clock::time_point)>;
    explicit LatestTaskRunner(const char* name = "mapping-check-worker", QThread::Priority priority = QThread::InheritPriority);
    ~LatestTaskRunner();
    LatestTaskRunner(const LatestTaskRunner&) = delete;
    LatestTaskRunner& operator=(const LatestTaskRunner&) = delete;
    void submit(Work work, Completion completion);
    void submit_with_context(ContextWork work, Completion completion);
    void cancel();
    // Cancel work, then destroy context children on the worker before any
    // subsequently submitted work. Retirement survives later cancellation.
    // Completions must not retain borrowed context facilities.
    void retire_context();
    // The priority of what runs now and later, for when something the user asked for waits on this worker.
    void set_priority(QThread::Priority priority) { thread_.setPriority(priority); }
    QThread::Priority priority() const { return thread_.priority(); }
    bool active() const noexcept { return active_; }
    bool pending() const noexcept { return pending_.has_value(); }
private:
    struct Task { ContextWork work; Completion completion; };
    void launch();
    QThread thread_;
    QObject* executor_ = nullptr;
    std::optional<Task> pending_;
    std::shared_ptr<std::stop_source> stop_;
    bool active_ = false;
    // Destroy this context before the other members, after joining the worker.
    QObject completion_context_;
};

} // namespace diffzilla::gui
