/**
 * @file tst_keyedmutex.cpp
 * @brief One mutex per key: work on one channel waits only for work on that channel.
 * @author SashexSRB
 */

#include <QtTest>
#include "src/utils/KeyedMutex.h"

#include <atomic>
#include <thread>
#include <vector>

using synapsys::utils::KeyedMutex;

class TestKeyedMutex : public QObject {
    Q_OBJECT

private slots:
    void sameKeySameMutexOtherKeyOther() {
        KeyedMutex keyed;
        QCOMPARE(keyed.of(7).get(), keyed.of(7).get());
        QVERIFY(keyed.of(7).get() != keyed.of(8).get());
        QCOMPARE(keyed.size(), size_t(2));
    }

    void oneKeyHeldDoesNotBlockAnother() {
        KeyedMutex keyed;
        const auto a = keyed.of(1);
        std::unique_lock<std::mutex> holdA(*a);

        // Another key is free while the first is held: a different list's move is not queued behind it.
        std::atomic<bool> got{ false };
        std::thread other([&] {
            const auto b = keyed.of(2);
            std::lock_guard<std::mutex> hold(*b);
            got = true;
        });
        other.join();
        QVERIFY(got);

        // The same key is not: it is refused while held.
        QVERIFY(!keyed.of(1)->try_lock());
    }

    void manyThreadsCountUnderOneKey() {
        KeyedMutex keyed;
        int counter = 0;
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t)
            threads.emplace_back([&] {
                for (int i = 0; i < 2000; ++i) {
                    const auto m = keyed.of(42);
                    std::lock_guard<std::mutex> hold(*m);
                    ++counter;
                }
            });
        for (auto& t : threads) t.join();
        QCOMPARE(counter, 16000);
    }
};

QTEST_APPLESS_MAIN(TestKeyedMutex)
#include "tst_keyedmutex.moc"
