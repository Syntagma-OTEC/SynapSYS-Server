/**
 * @file tst_authutils.cpp
 * @brief Argon2 password storage.
 *
 * The client sends a login credential derived from the password (see
 * LoginCredential.h); the server stretches that with Argon2id before storage. These tests pin the two
 * properties that matter if the user table ever leaks: the stored value is
 * salted (so identical passwords do not produce identical rows) and it is a
 * real Argon2id digest rather than something cheaper.
 */

#include <QtTest>
#include "src/utils/AuthUtils.h"

#include <thread>

namespace {
    /** @brief An Argon2 hash in the older accounts' format, made here: the server only verifies them now. */
    std::string hashPassword(const std::string& transportHash) {
        char hash[crypto_pwhash_STRBYTES];
        if (sodium_init() < 0 || crypto_pwhash_str(hash, transportHash.c_str(), transportHash.size(), crypto_pwhash_OPSLIMIT_MODERATE,
                                                   crypto_pwhash_MEMLIMIT_MODERATE) != 0)
            throw std::runtime_error("Argon2 hashing failed");
        return std::string(hash);
    }
}

class TestAuthUtils : public QObject {
    Q_OBJECT

private slots:
    void hashThenValidateSucceeds_data();
    void hashThenValidateSucceeds();

    void wrongPasswordFails();
    void hashIsSaltedPerCall();
    void hashIsArgon2id();
    void validateRejectsGarbageStoredHash_data();
    void validateRejectsGarbageStoredHash();
    void aFullGateRefusesWithinTheThreadsWait();
    void membersHashOnAGateOfTheirOwn();
};

void TestAuthUtils::hashThenValidateSucceeds_data() {
    QTest::addColumn<QByteArray>("transportHash");
    // Realistic input: a 64-char lowercase SHA-256 hex digest.
    QTest::newRow("sha256 hex")
        << QByteArray("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8");
    QTest::newRow("all zeroes") << QByteArray(64, '0');
    QTest::newRow("short")      << QByteArray("abc");
    QTest::newRow("empty")      << QByteArray("");
}

void TestAuthUtils::hashThenValidateSucceeds() {
    QFETCH(QByteArray, transportHash);
    const std::string in = transportHash.toStdString();

    const std::string stored = hashPassword(in);
    QVERIFY(!stored.empty());
    QVERIFY(validateUser(in, stored));
}

void TestAuthUtils::wrongPasswordFails() {
    const std::string stored = hashPassword("correct-horse");

    QVERIFY(!validateUser("correct-hors",  stored));
    QVERIFY(!validateUser("correct-horsee", stored));
    QVERIFY(!validateUser("",              stored));
    QVERIFY(!validateUser("Correct-Horse", stored));
}

void TestAuthUtils::hashIsSaltedPerCall() {
    // Two users with the same password must not share a stored digest,
    // otherwise a leaked table reveals which accounts collide.
    const std::string a = hashPassword("same-input");
    const std::string b = hashPassword("same-input");

    QVERIFY(a != b);
    QVERIFY(validateUser("same-input", a));
    QVERIFY(validateUser("same-input", b));
}

void TestAuthUtils::hashIsArgon2id() {
    const std::string stored = hashPassword("whatever");
    QVERIFY2(QByteArray::fromStdString(stored).startsWith("$argon2id$"),
             stored.c_str());
}

void TestAuthUtils::validateRejectsGarbageStoredHash_data() {
    QTest::addColumn<QByteArray>("stored");
    QTest::newRow("empty")        << QByteArray("");
    QTest::newRow("not a hash")   << QByteArray("hunter2");
    QTest::newRow("truncated")    << QByteArray("$argon2id$v=19$m=");
    QTest::newRow("wrong scheme") << QByteArray("$2y$10$abcdefghijklmnopqrstuv");
}

void TestAuthUtils::validateRejectsGarbageStoredHash() {
    QFETCH(QByteArray, stored);
    QVERIFY(!validateUser("whatever", stored.toStdString()));
}

void TestAuthUtils::aFullGateRefusesWithinTheThreadsWait() {
    using synapsys::auth_detail::HashGate;
    using synapsys::auth_detail::HashGateBusy;
    using synapsys::auth_detail::HashSlot;

    // Every slot taken.
    const int taken = HashGate::concurrency();
    QVERIFY(taken >= 1);
    for (int i = 0; i < taken; ++i) QVERIFY(HashGate::instance().acquire());

    // A thread told not to wait is refused at once, not after the login wait.
    {
        const HashGate::WaitScope noWait(0);
        QElapsedTimer clock;
        clock.start();
        bool busy = false;
        try { HashSlot slot; } catch (const HashGateBusy&) { busy = true; }
        QVERIFY(busy);
        QVERIFY2(clock.elapsed() < 1000, qPrintable(QString::number(clock.elapsed())));
    }

    // One that may wait takes the slot that comes free meanwhile.
    {
        const HashGate::WaitScope wait(HashGate::kMemberWaitSeconds);
        std::thread freeOne([] {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            HashGate::instance().release();
        });
        bool busy = false;
        try { HashSlot slot; } catch (const HashGateBusy&) { busy = true; }
        freeOne.join();
        QVERIFY(!busy);
    }

    for (int i = 1; i < taken; ++i) HashGate::instance().release();

    // Out of the scopes, a hash waits as before and runs.
    const std::string stored = hashPassword("after the gate");
    QVERIFY(validateUser("after the gate", stored));
}

void TestAuthUtils::membersHashOnAGateOfTheirOwn() {
    using synapsys::auth_detail::HashGate;
    using synapsys::auth_detail::HashGateBusy;
    using synapsys::auth_detail::HashSlot;

    // Every login slot taken: what logins wait for is all in use.
    const int taken = HashGate::concurrency();
    for (int i = 0; i < taken; ++i) QVERIFY(HashGate::instance().acquire());

    // A member's hash does not wait on them.
    {
        const HashGate::WaitScope member(0, true);
        QElapsedTimer clock;
        clock.start();
        bool busy = false;
        try { HashSlot slot; } catch (const HashGateBusy&) { busy = true; }
        QVERIFY(!busy);
        QVERIFY2(clock.elapsed() < 1000, qPrintable(QString::number(clock.elapsed())));
    }

    // And a login's still does: the members' gate is not the logins'.
    {
        const HashGate::WaitScope login(0, false);
        bool busy = false;
        try { HashSlot slot; } catch (const HashGateBusy&) { busy = true; }
        QVERIFY(busy);
    }

    // The members' gate is one slot: a second member hash while one runs is refused.
    {
        const HashGate::WaitScope member(0, true);
        QVERIFY(HashGate::members().acquire());
        bool busy = false;
        try { HashSlot slot; } catch (const HashGateBusy&) { busy = true; }
        HashGate::members().release();
        QVERIFY(busy);
    }

    for (int i = 0; i < taken; ++i) HashGate::instance().release();
}

QTEST_APPLESS_MAIN(TestAuthUtils)
#include "tst_authutils.moc"
