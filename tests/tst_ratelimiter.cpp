/**
 * @file tst_ratelimiter.cpp
 * @brief Sliding-window lockout behaviour.
 *
 * RateLimiter is what stands between the login handler and offline-speed
 * credential stuffing, and between the prekey endpoints and enumeration of
 * every user's key material. The lockout durations here are deliberately
 * short so the timing-dependent cases stay fast.
 */

#include <QtTest>
#include "src/services/RateLimiter.h"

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
    void aFullTableForgetsTheKeyThatFailedLongestAgo();
    void manyKeysStayWithinTheCap();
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

void TestRateLimiter::aFullTableForgetsTheKeyThatFailedLongestAgo() {
    RateLimiter limiter(2, 300, 60, 3);

    limiter.recordFailure(QStringLiteral("first"));
    limiter.recordFailure(QStringLiteral("second"));
    limiter.recordFailure(QStringLiteral("third"));

    // Failing again moves a key to the young end, so it is not the one to go.
    limiter.recordFailure(QStringLiteral("first"));
    QVERIFY(!limiter.isAllowed(QStringLiteral("first")));

    limiter.recordFailure(QStringLiteral("fourth"));
    QCOMPARE(limiter.size(), 3);

    // "second" failed longest ago, so it was forgotten; one more failure is
    // its first again, not the one that locks it out.
    limiter.recordFailure(QStringLiteral("second"));
    QVERIFY(limiter.isAllowed(QStringLiteral("second")));
    QVERIFY(!limiter.isAllowed(QStringLiteral("first")));
}

void TestRateLimiter::manyKeysStayWithinTheCap() {
    RateLimiter limiter(5, 300, 60, 1000);
    QElapsedTimer clock;
    clock.start();

    for (int i = 0; i < 200000; ++i)
        limiter.recordFailure(QStringLiteral("made-up-%1").arg(i));
    QCOMPARE(limiter.size(), 1000);

    // Every failure past the cap used to walk the whole table; this is a
    // generous bound for 200k constant-time insertions on any machine.
    QVERIFY2(clock.elapsed() < 10000, qPrintable(QStringLiteral("%1 ms").arg(clock.elapsed())));
}

QTEST_APPLESS_MAIN(TestRateLimiter)
#include "tst_ratelimiter.moc"
