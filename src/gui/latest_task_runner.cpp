#include "project_data_problem.hpp"
#include "latest_task_runner.hpp"
#include "diffzilla/task.hpp"
#include <QMetaObject>
#include <QPointer>
#include <utility>
#include <stdexcept>

namespace diffzilla::gui {

LatestTaskRunner::LatestTaskRunner(const char* name, QThread::Priority priority)
{
    executor_ = new QObject;
    executor_->moveToThread(&thread_);
    QObject::connect(&thread_, &QThread::finished, executor_, &QObject::deleteLater);
    thread_.setObjectName(QString::fromUtf8(name)); thread_.start(priority);
}
LatestTaskRunner::~LatestTaskRunner()
{
    pending_.reset();
    if (stop_) stop_->request_stop();
    thread_.quit(); thread_.wait();
}
void LatestTaskRunner::submit(Work work, Completion completion)
{
    if (!work) throw std::invalid_argument(internal_error("Background task requires work and completion"));
    submit_with_context([work = std::move(work)](std::stop_token stop, QObject&) { work(stop); }, std::move(completion));
}
void LatestTaskRunner::submit_with_context(ContextWork work, Completion completion)
{
    Q_ASSERT(QThread::currentThread() == completion_context_.thread());
    if (!work || !completion) throw std::invalid_argument(internal_error("Background task requires work and completion"));
    auto replaced = std::exchange(pending_, Task{std::move(work), std::move(completion)});
    if (stop_) stop_->request_stop();
    if (replaced) replaced->completion(std::make_exception_ptr(TaskCancelled{}), {});
    if (!active_) launch();
}
void LatestTaskRunner::cancel()
{
    Q_ASSERT(QThread::currentThread() == completion_context_.thread());
    auto discarded = std::exchange(pending_, std::nullopt);
    if (stop_) stop_->request_stop();
    if (discarded) discarded->completion(std::make_exception_ptr(TaskCancelled{}), {});
}
void LatestTaskRunner::retire_context()
{
    Q_ASSERT(QThread::currentThread() == completion_context_.thread());
    auto* executor = executor_;
    QMetaObject::invokeMethod(executor, [executor] {
        while (!executor->children().isEmpty()) delete executor->children().back();
    }, Qt::QueuedConnection);
    // Queue retirement first: cancellation callbacks can submit work or destroy
    // this runner. Do not access members after invoking them.
    cancel();
}
void LatestTaskRunner::launch()
{
    if (active_ || !pending_) return;
    auto stop = std::make_shared<std::stop_source>();
    auto task = std::move(*pending_); pending_.reset();
    stop_ = stop; active_ = true;
    QMetaObject::invokeMethod(executor_, [this, task = std::move(task), stop]() mutable {
        std::exception_ptr error;
        try { task.work(stop->get_token(), *executor_); }
        catch (...) { error = std::current_exception(); }
        task.work = {}; // Release retained inputs on the worker, not in a GUI callback.
        const auto finished = std::chrono::steady_clock::now();
        QMetaObject::invokeMethod(&completion_context_, [this, task = std::move(task), error, finished]() mutable {
            active_ = false; stop_.reset();
            QPointer<QObject> alive(&completion_context_);
            task.completion(error, finished);
            if (alive && !active_)
                launch();
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}

} // namespace diffzilla::gui
