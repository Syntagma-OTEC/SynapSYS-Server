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

QTEST_APPLESS_MAIN(TestAuthUtils)
#include "tst_authutils.moc"
