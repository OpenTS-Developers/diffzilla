#include "gui/output_read_coordinator.hpp"
#include "gui/latest_task_runner.hpp"
#include <QSignalSpy>
#include <QtTest>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>
using namespace diffzilla::gui;
class OutputReadTests final : public QObject
{
    Q_OBJECT
  private slots:
    void multiple_builds_and_owner_lifetime()
    {
        OutputReadCoordinator coordinator;
        QSignalSpy activity(&coordinator, &OutputReadCoordinator::buildActivityChanged);
        auto first = std::make_unique<QObject>();
        auto second = std::make_unique<QObject>();
        coordinator.set_build_active(first.get(), true);
        coordinator.set_build_active(second.get(), true);
        QVERIFY(coordinator.building());
        QCOMPARE(activity.count(), 1);
        coordinator.set_build_active(first.get(), false);
        QVERIFY(coordinator.building());
        QCOMPARE(activity.count(), 1);
        first.reset();
        QVERIFY(coordinator.building());
        second.reset();
        QVERIFY(!coordinator.building());
        QCOMPARE(activity.count(), 2);
        QVERIFY(!activity.back().at(0).toBool());
    }
    void readers_keep_build_preparation_waiting()
    {
        OutputReadCoordinator coordinator;
        bool ready = false;
        auto reader = std::make_unique<QObject>();
        QObject producer;
        coordinator.register_reader(reader.get(), [&] { return ready; });
        QVERIFY(!coordinator.readers_idle());
        coordinator.set_build_active(&producer, true);
        QVERIFY(!coordinator.readers_idle());
        ready = true;
        QVERIFY(coordinator.readers_idle());
        ready = false;
        QVERIFY(!coordinator.readers_idle());
        reader.reset();
        QVERIFY(coordinator.readers_idle());
        QVERIFY(coordinator.building());
        coordinator.set_build_active(&producer, false);
        QVERIFY(!coordinator.building());
    }
    void cancellation_waits_for_actual_reader_completion()
    {
        OutputReadCoordinator coordinator;
        std::atomic_bool entered = false, release = false;
        std::mutex mutex;
        std::condition_variable condition;
        LatestTaskRunner runner("shared-reader-test");
        struct Release {
            std::atomic_bool& flag;
            std::condition_variable& condition;
            ~Release()
            {
                flag = true;
                condition.notify_all();
            }
        } cleanup{release, condition};
        QObject reader, producer;
        bool completed = false;
        coordinator.register_reader(&reader, [&] { return !runner.active(); });
        connect(&coordinator, &OutputReadCoordinator::buildActivityChanged, &reader, [&](bool active) {
            if (active)
                runner.cancel();
        });
        runner.submit(
            [&](std::stop_token stop) {
                entered = true;
                while (!stop.stop_requested())
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                std::unique_lock lock(mutex);
                condition.wait(lock, [&] { return release.load(); });
            },
            [&](auto, auto) { completed = true; });
        QTRY_VERIFY_WITH_TIMEOUT(entered.load(), 3000);
        coordinator.set_build_active(&producer, true);
        QVERIFY(!coordinator.readers_idle());
        QVERIFY(!completed);
        release = true;
        condition.notify_all();
        QTRY_VERIFY_WITH_TIMEOUT(coordinator.readers_idle(), 3000);
        QVERIFY(completed);
    }
};
QTEST_GUILESS_MAIN(OutputReadTests)
#include "gui_output_read_tests.moc"
