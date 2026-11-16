/**
 * @file tst_credentialverifier.cpp
 * @brief What the server keeps of a credential, the known-device cookie, and network keys.
 *
 * The keyed verifier has to match only the credential and the account it was
 * made for, and only under the data key it was made with. The cookie has to
 * be the server's own, for one account, for a while. Network keys have to put
 * neighbours together and nobody else.
 */

#include <QtTest>
#include <sodium.h>

#include "src/services/CredentialVerifier.h"
#include "src/utils/NetworkKeys.h"

using namespace synapsys::auth;
using synapsys::services::FieldCipher;

namespace {
    const QString kAccount = QStringLiteral("00112233445566778899AABBCCDDEEFF");
    const QString kCredential = QString(64, QLatin1Char('a'));

    void installKey(char fill) {
        unsigned char key[FieldCipher::kKeyBytes];
        memset(key, fill, sizeof(key));
        FieldCipher::installDataKey(key);
    }
}

class TestCredentialVerifier : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); installKey('\x11'); }
    void cleanupTestCase() { FieldCipher::forgetDataKey(); }

    void aVerifierMatchesItsCredentialAndAccountOnly() {
        const QString kept = keyedVerifier(kAccount, kCredential);
        QVERIFY(kept.startsWith(kVerifierPrefix));
        QVERIFY(isKeyedVerifier(kept));
        QVERIFY(!isLegacyHash(kept));
        QVERIFY(keyedMatches(kept, kAccount, kCredential));

        QVERIFY(!keyedMatches(kept, kAccount, QString(64, QLatin1Char('b'))));
        QVERIFY(!keyedMatches(kept, QStringLiteral("FFEEDDCCBBAA99887766554433221100"), kCredential));
        // The account id is taken in either case, as the server writes it in capitals.
        QVERIFY(keyedMatches(kept, kAccount.toLower(), kCredential));
    }

    void anythingElseStoredMatchesNothing() {
        QVERIFY(!keyedMatches(QStringLiteral("revoked"), kAccount, kCredential));
        QVERIFY(!keyedMatches(QStringLiteral("$argon2id$v=19$m=65536,t=2,p=1$x$y"), kAccount, kCredential));
        QVERIFY(!keyedMatches(kVerifierPrefix + QString(64, QLatin1Char('0')), kAccount, kCredential));
        QVERIFY(!keyedMatches(kVerifierPrefix + QStringLiteral("zz"), kAccount, kCredential));
    }

    // Under another data key, what was kept opens nothing: a copied database is no use without it.
    void anotherDataKeyMatchesNothing() {
        const QString kept = keyedVerifier(kAccount, kCredential);
        installKey('\x22');
        QVERIFY(!keyedMatches(kept, kAccount, kCredential));
        installKey('\x11');
        QVERIFY(keyedMatches(kept, kAccount, kCredential));
    }

    void aCookieNamesItsAccountAndDevice() {
        const QString stored = keyedVerifier(kAccount, kCredential);
        const QString cookie = issueKnownDevice(42, stored);
        QVERIFY(cookie.startsWith(QLatin1String("kd1.")));
        const auto known = readKnownDevice(cookie);
        QVERIFY(known);
        QCOMPARE(known->userId, uint64_t(42));
        QCOMPARE(known->device.size(), 32);
        QVERIFY(known->isFor(42, stored));

        // Each one a device of its own.
        const auto other = readKnownDevice(issueKnownDevice(42, stored));
        QVERIFY(other && other->device != known->device);
    }

    // Another account, or the same one after its password changed, was revoked
    // or recovered: the cookie is no known device any more.
    void aCookieHoldsOnlyForItsAccountUnderItsPassword() {
        const QString stored = keyedVerifier(kAccount, kCredential);
        const auto known = readKnownDevice(issueKnownDevice(42, stored));
        QVERIFY(known);
        QVERIFY(!known->isFor(43, stored));
        QVERIFY(!known->isFor(42, keyedVerifier(kAccount, QString(64, QLatin1Char('c')))));
        QVERIFY(!known->isFor(42, QStringLiteral("revoked")));
    }

    void aTamperedOrForeignCookieIsRefused() {
        const QString cookie = issueKnownDevice(42, QStringLiteral("k1:x"));
        QVERIFY(readKnownDevice(cookie));

        // Every bit of what the cookie carries, flipped and written back: refused.
        const auto b64 = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;
        const QStringList parts = cookie.split(QLatin1Char('.'));
        QCOMPARE(parts.size(), 3);
        for (int part = 1; part <= 2; ++part) {
            const QByteArray bytes = QByteArray::fromBase64(parts[part].toLatin1(), b64);
            for (int i = 0; i < bytes.size(); ++i) {
                for (int bit = 0; bit < 8; ++bit) {
                    QByteArray flipped = bytes;
                    flipped[i] = static_cast<char>(flipped[i] ^ (1 << bit));
                    QStringList bad = parts;
                    bad[part] = QString::fromLatin1(flipped.toBase64(b64));
                    QVERIFY2(!readKnownDevice(bad.join(QLatin1Char('.'))), qPrintable(QStringLiteral("%1/%2/%3").arg(part).arg(i).arg(bit)));
                }
            }
        }

        // Every character changed: refused, unless it decodes to the same bytes (a last character's unused bits, which
        // made this test fail about once in thirty runs before 17g-7).
        for (int i = 4; i < cookie.size(); ++i) {
            if (cookie[i] == QLatin1Char('.')) continue;
            QString bad = cookie;
            bad[i] = bad[i] == QLatin1Char('A') ? QLatin1Char('B') : QLatin1Char('A');
            const QStringList badParts = bad.split(QLatin1Char('.'));
            const bool same = badParts.size() == 3
                && QByteArray::fromBase64(badParts[1].toLatin1(), b64) == QByteArray::fromBase64(parts[1].toLatin1(), b64)
                && QByteArray::fromBase64(badParts[2].toLatin1(), b64) == QByteArray::fromBase64(parts[2].toLatin1(), b64);
            if (same) continue;
            QVERIFY2(!readKnownDevice(bad), qPrintable(QString::number(i)));
        }
        QVERIFY(!readKnownDevice(QString()));
        QVERIFY(!readKnownDevice(QStringLiteral("kd1..")));
        QVERIFY(!readKnownDevice(cookie + QStringLiteral(".x")));

        // Another server's: another data key.
        installKey('\x33');
        QVERIFY(!readKnownDevice(cookie));
        installKey('\x11');
    }

    void neighboursShareANetworkAndNobodyElse() {
        using synapsys::net::networkKeysFor;
        const auto a = networkKeysFor(QStringLiteral("203.0.113.7"));
        QCOMPARE(a.host, QStringLiteral("203.0.113.7"));
        QCOMPARE(a.net, QStringLiteral("203.0.113.0/24"));
        QCOMPARE(networkKeysFor(QStringLiteral("203.0.113.200")).net, a.net);
        QVERIFY(networkKeysFor(QStringLiteral("203.0.114.7")).net != a.net);

        // IPv4 written as IPv6 is IPv4.
        QCOMPARE(networkKeysFor(QStringLiteral("::ffff:203.0.113.7")).host, a.host);

        // A whole /64 is one host; a /48 its network.
        const auto v6 = networkKeysFor(QStringLiteral("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
        QCOMPARE(networkKeysFor(QStringLiteral("2001:db8:1:2::1")).host, v6.host);
        QVERIFY(networkKeysFor(QStringLiteral("2001:db8:1:3::1")).host != v6.host);
        QCOMPARE(networkKeysFor(QStringLiteral("2001:db8:1:ffff::1")).net, v6.net);
        QVERIFY(networkKeysFor(QStringLiteral("2001:db8:2::1")).net != v6.net);

        // What does not parse shares only with itself.
        QCOMPARE(networkKeysFor(QStringLiteral("unknown")).host, QStringLiteral("unknown"));
    }

    // Last, as it is for good: kept keys work without the data key, and once
    // wiped (Second Apoptosis) nothing is made or matched any more.
    void keptKeysOutliveTheDataKeyUntilWiped() {
        const QString kept = keyedVerifier(kAccount, kCredential);
        const QString cookie = issueKnownDevice(42, kept);
        QVERIFY(prepareKeys());
        FieldCipher::forgetDataKey();
        QVERIFY(keyedMatches(kept, kAccount, kCredential));
        QVERIFY(readKnownDevice(cookie));

        wipeKeys();
        QVERIFY(keysWiped());
        QVERIFY(!keyedMatches(kept, kAccount, kCredential));
        QVERIFY(!readKnownDevice(cookie));
        QVERIFY_THROWS_EXCEPTION(std::runtime_error, keyedVerifier(kAccount, kCredential));
    }
};

QTEST_APPLESS_MAIN(TestCredentialVerifier)
#include "tst_credentialverifier.moc"
