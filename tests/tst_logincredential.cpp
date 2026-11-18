/**
 * @file tst_logincredential.cpp
 * @brief What a password and a backup code become before they leave the device.
 *
 * LoginCredential.h is the same file in the client and the server. The known
 * answers below are in both test suites, so the two copies cannot drift
 * without one of them failing.
 */

#include <QtTest>
#include "src/shared/LoginCredential.h"

using namespace synapsys::auth;

// Computed apart from this header, with libsodium called directly on the
// same composition: BLAKE2b-128 over tag, key and salt, then Argon2id13 at
// the interactive limits (2 passes, 64 MiB).
#define KAT_CREDENTIAL "5621b25221192cc1149d7cd0a3b124c68eebc1ccd253e61272618078954ed802"
#define KAT_LEGACY     "4b72e1338caa6315edd0257b09f34ea1459accf80bf935f1b2c23dbd49c16563"
#define KAT_VERIFIER   "cb70e3ed543f96d9ae06b737a1e5b83dd2290d5737cc37b387697b9d4432d9b7"

namespace {
    QByteArray identity(char fill) { return QByteArray(crypto_sign_PUBLICKEYBYTES, fill); }
    const QString kSalt = QStringLiteral("00112233445566778899aabbccddeeff");
}

class TestLoginCredential : public QObject {
    Q_OBJECT

private slots:
    void theCredentialIsAKnownAnswer();
    void theLegacyCredentialIsTheOneFromBefore53();
    void aProofOfWorkIsFoundAndChecked();
    void theCredentialIsBoundToTheServerAndTheSalt();
    void thePasswordIsTakenExactlyAsTyped();
    void malformedInputIsRefused();
    void freshSaltsAreSaltsAndDiffer();
    void backupCodesAreReadForgivingly_data();
    void backupCodesAreReadForgivingly();
    void freshBackupCodesAreDistinctAndWellFormed();
    void theVerifierIsAKnownAnswerAndOnlyForCodes();
    void theRecoveryMessageNamesEverythingItIsFor();
};

void TestLoginCredential::theCredentialIsAKnownAnswer() {
    const QString c = loginCredential(QStringLiteral("correct horse"), kSalt, identity('\x07'));
    QCOMPARE(c.size(), 64);
    QCOMPARE(c, QStringLiteral(KAT_CREDENTIAL));
}

// What an account from before protocol 53 was registered with, unchanged, and
// never the same as the credential of now.
void TestLoginCredential::theLegacyCredentialIsTheOneFromBefore53() {
    const QString legacy = legacyLoginCredential(QStringLiteral("correct horse"), kSalt, identity('\x07'));
    QCOMPARE(legacy, QStringLiteral(KAT_LEGACY));
    QVERIFY(legacy != loginCredential(QStringLiteral("correct horse"), kSalt, identity('\x07')));
}

void TestLoginCredential::aProofOfWorkIsFoundAndChecked() {
    const QByteArray challenge(kPowChallengeBytes, '\x2a');
    const QByteArray nonce = solvePow(challenge, 12);
    QCOMPARE(nonce.size(), kPowNonceBytes);
    QVERIFY(powZeroBits(challenge, nonce) >= 12);

    // Refused for a challenge of the wrong shape, or past the cap.
    QVERIFY(solvePow(QByteArray(3, 'x'), 8).isEmpty());
    QVERIFY(solvePow(challenge, kMaxPowBits + 1).isEmpty());
}

void TestLoginCredential::theCredentialIsBoundToTheServerAndTheSalt() {
    const QString a = loginCredential(QStringLiteral("pw"), kSalt, identity('\x01'));
    QCOMPARE(loginCredential(QStringLiteral("pw"), kSalt, identity('\x01')), a);

    // Another server, the same salt: another credential. A server cannot
    // hand out a salt it learnt elsewhere and be sent what logs in there.
    QVERIFY(loginCredential(QStringLiteral("pw"), kSalt, identity('\x02')) != a);
    QVERIFY(loginCredential(QStringLiteral("pw"), QStringLiteral("ffeeddccbbaa99887766554433221100"), identity('\x01')) != a);
    QVERIFY(loginCredential(QStringLiteral("pW"), kSalt, identity('\x01')) != a);

    // Upper- and lower-case hex name one salt.
    QCOMPARE(loginCredential(QStringLiteral("pw"), kSalt.toUpper(), identity('\x01')), a);
}

void TestLoginCredential::thePasswordIsTakenExactlyAsTyped() {
    QVERIFY(loginCredential(QStringLiteral(" pw "), kSalt, identity('\x01'))
            != loginCredential(QStringLiteral("pw"), kSalt, identity('\x01')));
}

void TestLoginCredential::malformedInputIsRefused() {
    QVERIFY_THROWS_EXCEPTION(std::invalid_argument, loginCredential(QStringLiteral("pw"), QStringLiteral("abc"), identity('\x01')));
    QVERIFY_THROWS_EXCEPTION(std::invalid_argument, loginCredential(QStringLiteral("pw"), QStringLiteral("zz112233445566778899aabbccddeeff"), identity('\x01')));
    QVERIFY_THROWS_EXCEPTION(std::invalid_argument, loginCredential(QStringLiteral("pw"), kSalt, QByteArray(31, '\x01')));
    QVERIFY_THROWS_EXCEPTION(std::invalid_argument, loginCredential(QStringLiteral("pw"), kSalt, QByteArray()));
}

void TestLoginCredential::freshSaltsAreSaltsAndDiffer() {
    const QString a = newLoginSalt(), b = newLoginSalt();
    QVERIFY(isLoginSalt(a));
    QVERIFY(isLoginSalt(b));
    QVERIFY(a != b);
}

void TestLoginCredential::backupCodesAreReadForgivingly_data() {
    QTest::addColumn<QString>("typed");
    QTest::addColumn<QString>("normal");
    QTest::newRow("as shown")      << "7K2M-Q9XB-4HTZ" << "7K2MQ9XB4HTZ";
    QTest::newRow("lower case")    << "7k2m-q9xb-4htz" << "7K2MQ9XB4HTZ";
    QTest::newRow("no dashes")     << "7K2MQ9XB4HTZ"   << "7K2MQ9XB4HTZ";
    QTest::newRow("spaces")        << " 7K2M Q9XB 4HTZ " << "7K2MQ9XB4HTZ";
    QTest::newRow("O for zero")    << "7K2M-Q9XB-4HTO" << "7K2MQ9XB4HT0";
    QTest::newRow("I and L for one") << "7K2M-Q9XB-4HIL" << "7K2MQ9XB4H11";
    QTest::newRow("U is no letter of it") << "7K2M-Q9XB-4HTU" << "";
    QTest::newRow("too short")     << "7K2M-Q9XB-4HT" << "";
    QTest::newRow("too long")      << "7K2M-Q9XB-4HTZZ" << "";
    QTest::newRow("an old code")   << "ABCDE-FGH23" << "";
    QTest::newRow("not ASCII")     << QString::fromUtf8("7K2M-Q9XB-4HTÄ") << "";
    QTest::newRow("empty")         << "" << "";
}

void TestLoginCredential::backupCodesAreReadForgivingly() {
    QFETCH(QString, typed);
    QFETCH(QString, normal);
    QCOMPARE(normalizedBackupCode(typed), normal);
}

void TestLoginCredential::freshBackupCodesAreDistinctAndWellFormed() {
    const QStringList codes = newBackupCodes();
    QCOMPARE(codes.size(), kBackupCodeCount);

    QStringList normal;
    for (const QString& code : codes) {
        QCOMPARE(code.size(), kBackupCodeLength + 2);
        QCOMPARE(code.at(4), QChar(u'-'));
        QCOMPARE(code.at(9), QChar(u'-'));
        // What is shown reads back as itself.
        QCOMPARE(normalizedBackupCode(code), QString(code).remove(u'-'));
        normal << normalizedBackupCode(code);
    }

    normal.removeDuplicates();
    QCOMPARE(normal.size(), kBackupCodeCount);
}

void TestLoginCredential::theVerifierIsAKnownAnswerAndOnlyForCodes() {
    const QString v = backupCodeVerifier(QStringLiteral("7K2M-Q9XB-4HTZ"));
    QCOMPARE(v, QStringLiteral(KAT_VERIFIER));

    // However it was typed.
    QCOMPARE(backupCodeVerifier(QStringLiteral("7k2mq9xb4htz")), v);
    QVERIFY(backupCodeVerifier(QStringLiteral("7K2M-Q9XB-4HTY")) != v);
    QVERIFY(backupCodeVerifier(QStringLiteral("ABCDE-FGH23")).isEmpty());
    QVERIFY(backupCodeVerifier(QString()).isEmpty());
}

void TestLoginCredential::theRecoveryMessageNamesEverythingItIsFor() {
    const QByteArray id = identity('\x05');
    const QString account = QStringLiteral("A1B2C3D4E5F60718293A4B5C6D7E8F90");
    const QByteArray challenge(32, '\x09');
    const QString cred(64, u'a');
    const QByteArray m = recoveryMessage(id, account, challenge, kSalt, cred);

    // Under its domain, every part framed with its length.
    QVERIFY(m.startsWith(QByteArrayLiteral("SynapSYS-recovery-v2")));
    QCOMPARE(m.size(), 20 + 5 * 4 + 32 + 32 + 32 + 16 + 32);

    // Each part changes it: the signature is good for this recovery alone.
    QVERIFY(recoveryMessage(identity('\x06'), account, challenge, kSalt, cred) != m);
    QVERIFY(recoveryMessage(id, QStringLiteral("B1B2C3D4E5F60718293A4B5C6D7E8F90"), challenge, kSalt, cred) != m);
    QVERIFY(recoveryMessage(id, account, QByteArray(32, '\x08'), kSalt, cred) != m);
    QVERIFY(recoveryMessage(id, account, challenge, QStringLiteral("ffeeddccbbaa99887766554433221100"), cred) != m);
    QVERIFY(recoveryMessage(id, account, challenge, kSalt, QString(64, u'b')) != m);

    // The account id is read however it was typed.
    QCOMPARE(recoveryMessage(id, account.toLower(), challenge, kSalt, cred), m);
}

QTEST_GUILESS_MAIN(TestLoginCredential)
#include "tst_logincredential.moc"
