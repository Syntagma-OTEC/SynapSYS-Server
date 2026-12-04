/**
 * @file tst_scheduler.cpp
 * @brief The scheduler that ends time-outs, locks and the invite pause, and runs the periodic sweeps.
 *
 * Whether those hold never depends on it, but whether clients are told and
 * the records cleared does: a job must run once, at its time, and not at all
 * once replaced or cancelled.
 */

#include <QtTest>
#include "src/services/Scheduler.h"

#include <QDateTime>
#include <QThread>
#include <QThreadPool>

#include <atomic>
#include <functional>
#include <stdexcept>
#include <mutex>
#include <vector>

using synapsys::services::Scheduler;

namespace {
    qint64 nowMs() { return QDateTime::currentMSecsSinceEpoch(); }
}

class TestScheduler : public QObject {
    Q_OBJECT

private slots:
    void runsJobsInTheOrderTheyAreDue() {
        Scheduler scheduler;
        std::mutex mutex;
        std::vector<int> ran;
        const qint64 base = nowMs();
        scheduler.at(base + 150, QStringLiteral("c"), [&] { std::lock_guard<std::mutex> l(mutex); ran.push_back(3); });
        scheduler.at(base + 50, QStringLiteral("a"), [&] { std::lock_guard<std::mutex> l(mutex); ran.push_back(1); });
        scheduler.at(base + 100, QStringLiteral("b"), [&] { std::lock_guard<std::mutex> l(mutex); ran.push_back(2); });

        QTRY_COMPARE_WITH_TIMEOUT(scheduler.pending(), 0, 2000);
        std::lock_guard<std::mutex> l(mutex);
        QCOMPARE(ran, (std::vector<int>{ 1, 2, 3 }));
    }

    void aPastTimeRunsAtOnce() {
        Scheduler scheduler;
        std::atomic<bool> ran{ false };
        scheduler.at(nowMs() - 60'000, QStringLiteral("late"), [&] { ran = true; });
        QTRY_VERIFY_WITH_TIMEOUT(ran.load(), 1000);
    }

    void aKeyScheduledAgainRunsOnceAtItsNewTime() {
        Scheduler scheduler;
        std::atomic<int> first{ 0 }, second{ 0 };
        scheduler.at(nowMs() + 50, QStringLiteral("timeout:1"), [&] { ++first; });
        scheduler.at(nowMs() + 200, QStringLiteral("timeout:1"), [&] { ++second; });

        QTest::qWait(120);
        QCOMPARE(first.load(), 0);
        QTRY_COMPARE_WITH_TIMEOUT(second.load(), 1, 2000);
        QTest::qWait(100);
        QCOMPARE(first.load(), 0);
        QCOMPARE(second.load(), 1);
    }

    void aCancelledJobNeverRuns() {
        Scheduler scheduler;
        std::atomic<bool> ran{ false };
        scheduler.at(nowMs() + 80, QStringLiteral("lock:9"), [&] { ran = true; });
        scheduler.cancel(QStringLiteral("lock:9"));
        QCOMPARE(scheduler.pending(), 0);
        QTest::qWait(200);
        QVERIFY(!ran.load());
    }

    void aJobMayScheduleAnotherAndAThrowStopsNothing() {
        Scheduler scheduler;
        std::atomic<int> ticks{ 0 };
        scheduler.at(nowMs(), QStringLiteral("bad"), [] { throw std::runtime_error("boom"); });
        std::function<void()> tick;
        tick = [&] {
            if (++ticks < 3) scheduler.at(nowMs() + 10, QStringLiteral("tick"), tick);
        };
        scheduler.at(nowMs() + 10, QStringLiteral("tick"), tick);
        QTRY_COMPARE_WITH_TIMEOUT(ticks.load(), 3, 2000);
    }

    void manyReschedulesDoNotGrowWithoutBound() {
        Scheduler scheduler;
        std::atomic<int> ran{ 0 };
        for (int i = 0; i < 10'000; ++i)
            scheduler.at(nowMs() + 60'000, QStringLiteral("same"), [&] { ++ran; });
        QCOMPARE(scheduler.pending(), 1);
        scheduler.at(nowMs(), QStringLiteral("same"), [&] { ++ran; });
        QTRY_COMPARE_WITH_TIMEOUT(ran.load(), 1, 1000);
    }

    void stoppingDropsWhatWaits() {
        std::atomic<bool> ran{ false };
        {
            Scheduler scheduler;
            scheduler.at(nowMs() + 100, QStringLiteral("never"), [&] { ran = true; });
            scheduler.stop();
            scheduler.at(nowMs(), QStringLiteral("after"), [&] { ran = true; });
        }
        QTest::qWait(200);
        QVERIFY(!ran.load());
    }

    void aRepeatingJobRunsUntilCancelledEvenFromItsOwnRun() {
        Scheduler scheduler;
        std::atomic<int> ran{ 0 };
        scheduler.every(QStringLiteral("again"), 0, 10, [&] {
            if (++ran == 3) scheduler.cancel(QStringLiteral("again"));
        });
        QTRY_COMPARE_WITH_TIMEOUT(ran.load(), 3, 2000);
        QTest::qWait(100);
        QCOMPARE(ran.load(), 3);
        QCOMPARE(scheduler.pending(), 0);
    }

    void aRepeatingJobReplacedByAtRunsOnce() {
        Scheduler scheduler;
        std::atomic<int> ran{ 0 };
        scheduler.every(QStringLiteral("k"), 60'000, 10, [&] { ran += 100; });
        scheduler.at(nowMs(), QStringLiteral("k"), [&] { ++ran; });
        QTRY_COMPARE_WITH_TIMEOUT(ran.load(), 1, 1000);
        QTest::qWait(100);
        QCOMPARE(ran.load(), 1);
        QCOMPARE(scheduler.pending(), 0);
    }

    void startAloneSkipsWhileTheLastStillRuns() {
        QThreadPool pool;
        std::atomic<bool> busy{ false };
        std::atomic<bool> release{ false };
        std::atomic<int> ran{ 0 };
        synapsys::services::startAlone(pool, busy, [&] { ++ran; while (!release.load()) QThread::msleep(5); });
        QTRY_VERIFY_WITH_TIMEOUT(busy.load() && ran.load() == 1, 1000);
        synapsys::services::startAlone(pool, busy, [&] { ++ran; });
        release = true;
        pool.waitForDone();
        QCOMPARE(ran.load(), 1);
        QVERIFY(!busy.load());

        synapsys::services::startAlone(pool, busy, [&] { ++ran; });
        pool.waitForDone();
        QCOMPARE(ran.load(), 2);
    }
};

QTEST_GUILESS_MAIN(TestScheduler)
#include "tst_scheduler.moc"
