/**
 * @file tst_fieldcipher.cpp
 * @brief Sealing of the users table's personal columns.
 *
 * What every write and read depend on: a value opens only where it
 * was sealed, under the key it was sealed with, and the username index is
 * stable, case-blind and keyed.
 */

#include <QtTest>
#include <sodium.h>
#include "src/security/FieldCipher.h"

using synapsys::services::FieldCipher;

class TestFieldCipher : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void roundTrips();
    void emptyStaysEmpty();
    void sealsDifferentlyEachTime();
    void opensOnlyInItsOwnColumnAndRow();
    void wrongKeyDoesNotOpen();
    void alteredValueDoesNotOpen();
    void indexIsStableAndCaseBlind();
    void indexDependsOnTheKey();
    void rejectsAShortKey();
    void wipeAllEndsEveryCipher();

private:
    static QByteArray key(char fill) { return QByteArray(FieldCipher::kKeyBytes, fill); }
};

void TestFieldCipher::initTestCase() {
    QVERIFY(sodium_init() >= 0);
}

void TestFieldCipher::roundTrips() {
    const FieldCipher c(key('a'));
    const QString bio = QStringLiteral("Zweite Zeile\nmit Umlauten: äöü, and an emoji 🙂");
    const QString sealed = c.seal(bio, "bio", 42);

    QVERIFY(!sealed.contains(QStringLiteral("Umlauten")));
    QCOMPARE(c.open(sealed, "bio", 42).value_or(QString()), bio);
}

void TestFieldCipher::emptyStaysEmpty() {
    const FieldCipher c(key('a'));
    QCOMPARE(c.seal(QString(), "bio", 1), QString());
    QCOMPARE(c.open(QString(), "bio", 1), std::optional<QString>(QString()));
}

void TestFieldCipher::sealsDifferentlyEachTime() {
    const FieldCipher c(key('a'));
    QVERIFY(c.seal(QStringLiteral("alice"), "username", 7) != c.seal(QStringLiteral("alice"), "username", 7));
}

void TestFieldCipher::opensOnlyInItsOwnColumnAndRow() {
    const FieldCipher c(key('a'));
    const QString sealed = c.seal(QStringLiteral("alice"), "username", 7);

    QVERIFY(!c.open(sealed, "bio", 7).has_value());
    QVERIFY(!c.open(sealed, "username", 8).has_value());
}

void TestFieldCipher::wrongKeyDoesNotOpen() {
    const QString sealed = FieldCipher(key('a')).seal(QStringLiteral("alice"), "username", 7);
    QVERIFY(!FieldCipher(key('b')).open(sealed, "username", 7).has_value());
}

void TestFieldCipher::alteredValueDoesNotOpen() {
    const FieldCipher c(key('a'));
    QByteArray raw = QByteArray::fromBase64(c.seal(QStringLiteral("alice"), "username", 7).toLatin1());
    raw[raw.size() - 1] = static_cast<char>(raw[raw.size() - 1] ^ 1);

    QVERIFY(!c.open(QString::fromLatin1(raw.toBase64()), "username", 7).has_value());
    QVERIFY(!c.open(QStringLiteral("not base64 at all!"), "username", 7).has_value());
    QVERIFY(!c.open(QStringLiteral("QUJD"), "username", 7).has_value());   // too short to hold a nonce
}

void TestFieldCipher::indexIsStableAndCaseBlind() {
    const FieldCipher c(key('a'));
    const QString idx = c.usernameIndex(QStringLiteral("Alice"));

    QCOMPARE(idx.size(), 64);
    QCOMPARE(c.usernameIndex(QStringLiteral("alice")), idx);
    QCOMPARE(FieldCipher(key('a')).usernameIndex(QStringLiteral("ALICE")), idx);
    QVERIFY(c.usernameIndex(QStringLiteral("alicf")) != idx);
}

void TestFieldCipher::indexDependsOnTheKey() {
    QVERIFY(FieldCipher(key('a')).usernameIndex(QStringLiteral("alice"))
            != FieldCipher(key('b')).usernameIndex(QStringLiteral("alice")));
}

void TestFieldCipher::rejectsAShortKey() {
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, FieldCipher(QByteArray(16, 'a')));
}

void TestFieldCipher::wipeAllEndsEveryCipher() {
    // Last: once wiped, no cipher in this process works again.
    const FieldCipher kept(key('a'));
    const FieldCipher copy = kept;
    const QString sealed = kept.seal(QStringLiteral("alice"), "username", 7);

    // A data key still kept, as before the start forgets it, goes with the ciphers.
    unsigned char derived[FieldCipher::kKeyBytes];
    FieldCipher::installDataKey(reinterpret_cast<const unsigned char*>(key('c').constData()));
    QVERIFY(FieldCipher::deriveFromDataKey("TestKey_", 1, derived));

    FieldCipher::wipeAll();

    QVERIFY(!FieldCipher::deriveFromDataKey("TestKey_", 1, derived));

    QVERIFY(!kept.open(sealed, "username", 7).has_value());
    QVERIFY(!copy.open(sealed, "username", 7).has_value());
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, kept.seal(QStringLiteral("alice"), "username", 7));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, copy.usernameIndex(QStringLiteral("alice")));
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, FieldCipher(key('b')).tag("x", 16));
}

QTEST_APPLESS_MAIN(TestFieldCipher)
#include "tst_fieldcipher.moc"
