/**
 * @file tst_ratelimiter.cpp
 * @brief Sliding-window lockout behaviour, and the refilling budgets.
 *
 * RateLimiter is what stands between the login handler and offline-speed
 * credential stuffing, and between the prekey endpoints and enumeration of
 * every user's key material. The lockout durations here are deliberately
 * short so the timing-dependent cases stay fast.
 */

#include <QtTest>
#include "src/services/RateLimiter.h"

#include <atomic>
#include <thread>
#include <vector>

using synapsys::services::RateLimiter;

class TestRateLimiter : public QObject {
    Q_OBJECT

private slots:
    void unseenKeyIsAllowed();
    void allowedUpToThreshold();
    void locksOutAtThreshold();
    void reportsSecondsUntilUnlocked();
    void unlocksAfterLockoutElapses();
    void successClearsAccumulatedFailures();
    void keysAreTrackedIndependently();
    void windowExpiryResetsTheCount();
    void aFullTableNeverDropsALockout();
    void aSpentKeyMakesRoom();
    void manyKeysStayWithinTheCap();
    void aBudgetAllowsABurstThenRefuses();
    void aBudgetRefillsStepByStepWithoutLockout();
    void aBudgetBackToFullIsForgotten();
    void aBudgetSpendsAnAmountOrNothing();
    void keysAreClearedByAPart();
    void racingTakesGetTheLastOneOnce();
    void takeAllSpendsEveryKeyOrNone();
};

void TestRateLimiter::unseenKeyIsAllowed() {
    RateLimiter limiter(3, 300, 60);
    QVERIFY(limiter.isAllowed(QStringLiteral("nobody")));
    QCOMPARE(limiter.secondsUntilUnlocked(QStringLiteral("nobody")), 0);
}

void TestRateLimiter::allowedUpToThreshold() {
    RateLimiter limiter(5, 300, 60);
    const QString key = QStringLiteral("alice");

    for (int i = 0; i < 4; ++i) {
        limiter.recordFailure(key);
        QVERIFY2(limiter.isAllowed(key), qPrintable(QStringLiteral("locked out after %1").arg(i + 1)));
    }
}

void TestRateLimiter::locksOutAtThreshold() {
    RateLimiter limiter(5, 300, 60);
    const QString key = QStringLiteral("alice");

    for (int i = 0; i < 5; ++i) limiter.recordFailure(key);
    QVERIFY(!limiter.isAllowed(key));
}

void TestRateLimiter::reportsSecondsUntilUnlocked() {
    RateLimiter limiter(2, 300, 30);
    const QString key = QStringLiteral("bob");

    limiter.recordFailure(key);
    limiter.recordFailure(key);

    const int wait = limiter.secondsUntilUnlocked(key);
    QVERIFY2(wait > 25 && wait <= 30, qPrintable(QString::number(wait)));
}

void TestRateLimiter::unlocksAfterLockoutElapses() {
    RateLimiter limiter(2, 300, 1);          // 1s lockout
    const QString key = QStringLiteral("carol");

    limiter.recordFailure(key);
    limiter.recordFailure(key);
    QVERIFY(!limiter.isAllowed(key));

    QTest::qWait(1200);
    QVERIFY(limiter.isAllowed(key));
}

void TestRateLimiter::successClearsAccumulatedFailures() {
    RateLimiter limiter(3, 300, 60);
    const QString key = QStringLiteral("dave");

    limiter.recordFailure(key);
    limiter.recordFailure(key);
    limiter.recordSuccess(key);

    // A correct login must not leave the account one failure from lockout.
    limiter.recordFailure(key);
    limiter.recordFailure(key);
    QVERIFY(limiter.isAllowed(key));
}

void TestRateLimiter::keysAreTrackedIndependently() {
    RateLimiter limiter(2, 300, 60);

    limiter.recordFailure(QStringLiteral("victim"));
    limiter.recordFailure(QStringLiteral("victim"));

    QVERIFY(!limiter.isAllowed(QStringLiteral("victim")));
    QVERIFY(limiter.isAllowed(QStringLiteral("bystander")));   // no collateral lockout
}

void TestRateLimiter::windowExpiryResetsTheCount() {
    RateLimiter limiter(3, 1, 60);           // 1s window
    const QString key = QStringLiteral("erin");

    limiter.recordFailure(key);
    limiter.recordFailure(key);

    // The window check is `windowStart.secsTo(now) > windowSeconds_`, and
    // secsTo() truncates to whole seconds - so a 1s window only lapses after
    // more than *two* seconds of wall clock. Irrelevant at the real
    // configured values (60s / 300s / 600s), but the test has to respect it.
    QTest::qWait(2200);

    limiter.recordFailure(key);              // first failure of a fresh window
    limiter.recordFailure(key);
    QVERIFY(limiter.isAllowed(key));
}

void TestRateLimiter::aFullTableNeverDropsALockout() {
    RateLimiter limiter(2, 300, 60, 3);

    // A real name locked out, then a flood of made-up ones.
    limiter.recordFailure(QStringLiteral("victim"));
    limiter.recordFailure(QStringLiteral("victim"));
    QVERIFY(!limiter.isAllowed(QStringLiteral("victim")));

    limiter.recordFailure(QStringLiteral("second"));
    limiter.recordFailure(QStringLiteral("third"));
    for (int i = 0; i < 100; ++i) limiter.recordFailure(QStringLiteral("made-up-%1").arg(i));

    // Still locked, and the newcomers were counted in shares: a newcomer
    // that keeps failing is refused with its share...
    QVERIFY(!limiter.isAllowed(QStringLiteral("victim")));
    limiter.recordFailure(QStringLiteral("again"));
    limiter.recordFailure(QStringLiteral("again"));
    QVERIFY(!limiter.isAllowed(QStringLiteral("again")));
    QVERIFY(limiter.secondsUntilUnlocked(QStringLiteral("again")) > 0);

    // ...but the flood does not shut out every newcomer at once.
    int allowed = 0;
    for (int i = 0; i < 200; ++i) allowed += limiter.isAllowed(QStringLiteral("never-seen-%1").arg(i)) ? 1 : 0;
    QVERIFY(allowed > 0);
    QVERIFY(limiter.size() <= 3 + 64);
}

void TestRateLimiter::aSpentKeyMakesRoom() {
    RateLimiter limiter(5, 1, 1, 3);          // 1s window, 1s lockout (counted in whole seconds)

    limiter.recordFailure(QStringLiteral("first"));
    limiter.recordFailure(QStringLiteral("second"));
    limiter.recordFailure(QStringLiteral("third"));
    QTest::qWait(2100);

    // Their windows are over: a newcomer gets a place of its own.
    for (int i = 0; i < 4; ++i) limiter.recordFailure(QStringLiteral("fourth"));
    QCOMPARE(limiter.size(), 3);
    limiter.recordFailure(QStringLiteral("fourth"));
    QVERIFY(!limiter.isAllowed(QStringLiteral("fourth")));
    QVERIFY(limiter.isAllowed(QStringLiteral("other")));
}

void TestRateLimiter::manyKeysStayWithinTheCap() {
    RateLimiter limiter(5, 300, 60, 1000);
    QElapsedTimer clock;
    clock.start();

    for (int i = 0; i < 200000; ++i)
        limiter.recordFailure(QStringLiteral("made-up-%1").arg(i));

    // The cap, and the shared counts past it.
    QVERIFY(limiter.size() <= 1000 + 64);

    // Each failure past the cap looks at a few keys at most; this is a
    // generous bound for 200k constant-time insertions on any machine.
    QVERIFY2(clock.elapsed() < 10000, qPrintable(QStringLiteral("%1 ms").arg(clock.elapsed())));
}

void TestRateLimiter::aBudgetAllowsABurstThenRefuses() {
    // Five at once, then five every ten seconds: one every two.
    RateLimiter budget = RateLimiter::refilling(5, 10);
    const QString key = QStringLiteral("busy");

    for (int i = 0; i < 5; ++i) {
        QVERIFY2(budget.isAllowed(key), qPrintable(QStringLiteral("refused at %1").arg(i + 1)));
        budget.recordFailure(key);
    }
    QVERIFY(!budget.isAllowed(key));

    // Told how long until the next one, not the whole window.
    const int wait = budget.secondsUntilUnlocked(key);
    QVERIFY2(wait >= 1 && wait <= 2, qPrintable(QString::number(wait)));
    QCOMPARE(budget.lockouts().size(), 1);

    // Others are untouched.
    QVERIFY(budget.isAllowed(QStringLiteral("quiet")));
}

void TestRateLimiter::aBudgetRefillsStepByStepWithoutLockout() {
    // Twenty a second: one back every fifty milliseconds.
    RateLimiter budget = RateLimiter::refilling(20, 1);
    const QString key = QStringLiteral("steady");

    for (int i = 0; i < 20; ++i) budget.recordFailure(key);
    QVERIFY(!budget.isAllowed(key));

    // A little later, one is back: slowed to the rate, not shut out for a window.
    QTest::qWait(120);
    QVERIFY(budget.isAllowed(key));
    budget.recordFailure(key);

    // Spending past empty does not run up a debt.
    for (int i = 0; i < 50; ++i) budget.recordFailure(key);
    QTest::qWait(120);
    QVERIFY(budget.isAllowed(key));
}

void TestRateLimiter::aBudgetBackToFullIsForgotten() {
    RateLimiter budget = RateLimiter::refilling(10, 1);
    budget.recordFailure(QStringLiteral("once"));
    QCOMPARE(budget.size(), 1);

    // Full again after a second; asked about, it leaves the table.
    QTest::qWait(1100);
    QVERIFY(budget.isAllowed(QStringLiteral("once")));
    QCOMPARE(budget.size(), 0);

    // A console unlock is recordSuccess(): full at once.
    for (int i = 0; i < 10; ++i) budget.recordFailure(QStringLiteral("spent"));
    QVERIFY(!budget.isAllowed(QStringLiteral("spent")));
    budget.recordSuccess(QStringLiteral("spent"));
    QVERIFY(budget.isAllowed(QStringLiteral("spent")));
}

void TestRateLimiter::aBudgetSpendsAnAmountOrNothing() {
    RateLimiter budget = RateLimiter::refilling(1000, 3600);

    QVERIFY(budget.trySpend(QStringLiteral("writer"), 600));
    int retry = 0;
    QVERIFY(!budget.trySpend(QStringLiteral("writer"), 600, &retry));
    QVERIFY(retry > 0);

    // Refused spends nothing: what is left still goes.
    QVERIFY(budget.trySpend(QStringLiteral("writer"), 400));
    QVERIFY(!budget.trySpend(QStringLiteral("writer"), 1));

    // Each key its own; more than the whole never fits.
    QVERIFY(!budget.trySpend(QStringLiteral("other"), 1001));
    QVERIFY(budget.trySpend(QStringLiteral("other"), 1000));

    // Not for a failure counter.
    RateLimiter counter(3, 60, 60);
    QVERIFY(!counter.trySpend(QStringLiteral("x"), 1));
}

void TestRateLimiter::keysAreClearedByAPart() {
    RateLimiter limiter(1, 300, 60);
    for (const char* key : { "10.0.0.1|alice", "10.0.0.2|alice", "10.0.0.1|bob" })
        limiter.recordFailure(QString::fromLatin1(key));
    QVERIFY(!limiter.isAllowed(QStringLiteral("10.0.0.2|alice")));

    // Every address's lockout of one name, and nothing else.
    limiter.recordSuccessWhere([](const QString& k) { return k.endsWith(QStringLiteral("|alice")); });
    QVERIFY(limiter.isAllowed(QStringLiteral("10.0.0.1|alice")));
    QVERIFY(limiter.isAllowed(QStringLiteral("10.0.0.2|alice")));
    QVERIFY(!limiter.isAllowed(QStringLiteral("10.0.0.1|bob")));
}

void TestRateLimiter::racingTakesGetTheLastOneOnce() {
    // A budget's last token, a counter's last attempt and a pair's go to exactly one of the threads that race for it.
    constexpr int kThreads = 16, kRounds = 200;
    RateLimiter budget = RateLimiter::refilling(1, 3600);
    RateLimiter counter(1, 3600, 3600);
    RateLimiter pair(1, 3600, 3600);

    for (RateLimiter* limiter : { &budget, &counter, &pair }) {
        for (int round = 0; round < kRounds; ++round) {
            const QString key = QString::number(round);
            const QString other = key + QStringLiteral("/other");
            std::atomic<bool> go{ false };
            std::atomic<int> won{ 0 };
            std::vector<std::thread> threads;
            for (int t = 0; t < kThreads; ++t)
                threads.emplace_back([&] {
                    while (!go.load()) std::this_thread::yield();
                    if (limiter == &pair ? limiter->takeAll({ key, other }) : limiter->take(key)) ++won;
                });
            go = true;
            for (std::thread& t : threads) t.join();
            QCOMPARE(won.load(), 1);
        }
    }
}

void TestRateLimiter::takeAllSpendsEveryKeyOrNone() {
    RateLimiter counter(2, 3600, 3600);
    const QString address = QStringLiteral("10.0.0.1"), account = QStringLiteral("codeopen:7");

    // A locked key refuses the pair and counts nothing on the other.
    counter.recordFailure(account);
    counter.recordFailure(account);
    QVERIFY(!counter.takeAll({ address, account }));
    QVERIFY(counter.take(address));
    QVERIFY(counter.take(address));
    QVERIFY(!counter.isAllowed(address));

    // A pass counts on both.
    const QString a = QStringLiteral("a"), b = QStringLiteral("b");
    QVERIFY(counter.takeAll({ a, b }));
    QVERIFY(counter.takeAll({ a, b }));
    QVERIFY(!counter.isAllowed(a));
    QVERIFY(!counter.isAllowed(b));
}

QTEST_APPLESS_MAIN(TestRateLimiter)
#include "tst_ratelimiter.moc"
