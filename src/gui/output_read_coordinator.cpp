#include "project_data_problem.hpp"
#include "output_read_coordinator.hpp"
#include <QCoreApplication>
#include <QThread>
#include <QTimer>
#include <stdexcept>

namespace diffzilla::gui
{
OutputReadCoordinator::OutputReadCoordinator(QObject* parent) : QObject(parent)
{
    outside_poll_ = new QTimer(this);
    outside_poll_->setInterval(500);
    connect(outside_poll_, &QTimer::timeout, this, [this] {
        if (probe_ && probe_()) {
            outside_quiet_ = 0;
            return;
        }
        // One compiler ending usually means another about to start, so it takes two looks.
        if (++outside_quiet_ < 2)
            return;
        outside_poll_->stop();
        const bool before = building();
        outside_ = false;
        if (before != building())
            emit buildActivityChanged(building());
    });
}
void OutputReadCoordinator::set_compile_probe(std::function<bool()> probe) { probe_ = std::move(probe); }
bool OutputReadCoordinator::check_outside_compile()
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (outside_)
        return true;
    if (!builds_.empty())
        return false;
    if (!probe_ || !probe_()) {
        ignoring_outside_ = false;
        return false;
    }
    if (ignoring_outside_)
        return false;
    outside_ = true;
    outside_quiet_ = 0;
    outside_poll_->start();
    emit buildActivityChanged(true);
    return true;
}
bool OutputReadCoordinator::read_despite_outside_compile()
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (!outside_)
        return false;
    outside_poll_->stop();
    ignoring_outside_ = true;
    const bool before = building();
    outside_ = false;
    if (before != building())
        emit buildActivityChanged(building());
    return true;
}
QString OutputReadCoordinator::wait_text() const
{
    return outside_ && builds_.empty() ? QStringLiteral("Waiting for the compile to finish. Press F5 to read now.")
                                       : QStringLiteral("Waiting for the running build to finish.");
}
void OutputReadCoordinator::register_reader(QObject* owner, std::function<bool()> idle)
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (!owner || owner->thread() != thread() || !idle)
        throw std::invalid_argument(internal_error("Output reader requires an owner and idle callback on the GUI thread"));
    const bool present = readers_.contains(owner);
    readers_.insert_or_assign(owner, Reader{owner, std::move(idle)});
    if (!present)
        connect(owner, &QObject::destroyed, this, [this, owner] { readers_.erase(owner); });
}
void OutputReadCoordinator::remove_reader(QObject* owner)
{
    Q_ASSERT(QThread::currentThread() == thread());
    readers_.erase(owner);
}
void OutputReadCoordinator::set_build_active(QObject* owner, bool active)
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (!owner || owner->thread() != thread())
        throw std::invalid_argument(internal_error("Build activity requires an owner on the GUI thread"));
    const bool before = building();
    if (active) {
        if (!known_builds_.contains(owner)) {
            known_builds_.insert(owner);
            connect(owner, &QObject::destroyed, this, [this, owner] {
                const bool before = building();
                known_builds_.remove(owner);
                builds_.remove(owner);
                if (before != building())
                    emit buildActivityChanged(building());
            });
        }
        builds_.insert(owner);
    } else
        builds_.remove(owner);
    // The synchronous signal stops readers before BuildPanel can poll readiness.
    if (before != building())
        emit buildActivityChanged(building());
}
bool OutputReadCoordinator::readers_idle() const
{
    Q_ASSERT(QThread::currentThread() == thread());
    for (const auto& [owner, reader] : readers_) {
        (void)owner;
        if (reader.owner && !reader.idle())
            return false;
    }
    return true;
}
OutputReadCoordinator& output_reads()
{
    auto* application = QCoreApplication::instance();
    if (!application || QThread::currentThread() != application->thread())
        throw std::logic_error(internal_error("Output read coordination requires the application thread"));
    static QPointer<OutputReadCoordinator> instance;
    if (!instance)
        instance = new OutputReadCoordinator(application);
    return *instance;
}
} // namespace diffzilla::gui
