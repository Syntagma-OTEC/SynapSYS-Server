/**
 * @file tst_invitecodeservice.cpp
 * @brief Single-use invite code lifecycle.
 *
 * Registration is invite-only, so these codes are the entire admission
 * control for an instance. The cases that matter are the ones where a code
 * must NOT work twice, and the rollback path added so a failed registration
 * does not silently burn the invite.
 */

#include <QtTest>
#include <QTemporaryDir>
#include <QFile>
#include "src/services/InviteCodeService.h"

using synapsys::services::InviteCodeService;
using synapsys::services::InviteResult;

class TestInviteCodeService : public QObject {
    Q_OBJECT

private slots:
    void init();

    void generatedCodeIsAcceptedOnce();
    void secondUseIsRejected();
    void unknownCodeIsRejected_data();
    void unknownCodeIsRejected();
    void expiredCodeIsRejected();
    void releaseMakesAConsumedCodeUsableAgain();
    void releaseIsANoOpForAnUnusedCode();
    void releaseIsANoOpForAnUnknownCode();
    void statePersistsAcrossInstances();
    void forgetUserUnlinksOnlyThatAccount();
    void codeFormatIsHumanReadable();
    void generatedCodesAreDistinct();
    void longExpiredCodesGoWithoutANewOne();
    void oneCreatorCannotTakeTheWholePool();
    void creatorOfNamesWhoMadeAnUnusedCode();

private:
    QTemporaryDir dir_;
    QString path_;
};

void TestInviteCodeService::init() {
    QVERIFY(dir_.isValid());
    // Fresh file per test so cases cannot leak state into each other.
    path_ = dir_.filePath(QStringLiteral("invites_%1.json").arg(QTest::currentTestFunction()));
    QFile::remove(path_);
}

void TestInviteCodeService::longExpiredCodesGoWithoutANewOne() {
    QString stale, fresh;
    {
        InviteCodeService svc(path_);
        stale = svc.generate(-31 * 24);        // expired 31 days ago
        fresh = svc.generate();
        QCOMPARE(svc.validateAndConsume(fresh, QStringLiteral("42")), InviteResult::Valid);
    }

    // At the next start the stale one is gone; the used one stays, as it should.
    {
        InviteCodeService svc(path_);
        QCOMPARE(svc.list().size(), 1);
        QCOMPARE(svc.list().first().code, fresh);
    }

    // And from the hourly sweep, with nobody making a code.
    {
        InviteCodeService svc(path_);
        stale = svc.generate(-31 * 24);
        QCOMPARE(svc.list().size(), 2);
        svc.prune();
        QCOMPARE(svc.list().size(), 1);
    }
}

void TestInviteCodeService::generatedCodeIsAcceptedOnce() {
    InviteCodeService svc(path_);
    const QString code = svc.generate();

    QVERIFY(!code.isEmpty());
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
}

void TestInviteCodeService::secondUseIsRejected() {
    InviteCodeService svc(path_);
    const QString code = svc.generate();

    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("bob")),   InviteResult::AlreadyUsed);
}

void TestInviteCodeService::unknownCodeIsRejected_data() {
    QTest::addColumn<QString>("code");
    QTest::newRow("empty")     << QString();
    QTest::newRow("made up")   << QStringLiteral("ABCD-EFGH");
    QTest::newRow("lowercase") << QStringLiteral("abcd-efgh");
    QTest::newRow("no dash")   << QStringLiteral("ABCDEFGH");
}

void TestInviteCodeService::unknownCodeIsRejected() {
    QFETCH(QString, code);
    InviteCodeService svc(path_);
    svc.generate();                            // a real code exists, but not this one
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::NotFound);
}

void TestInviteCodeService::expiredCodeIsRejected() {
    InviteCodeService svc(path_);
    const QString code = svc.generate(-1);     // expired an hour ago
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Expired);
}

void TestInviteCodeService::releaseMakesAConsumedCodeUsableAgain() {
    InviteCodeService svc(path_);
    const QString code = svc.generate();

    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
    svc.release(code);                         // registration failed after consuming
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
}

void TestInviteCodeService::releaseIsANoOpForAnUnusedCode() {
    InviteCodeService svc(path_);
    const QString code = svc.generate();

    svc.release(code);                         // must not "un-use" something unused
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
    QCOMPARE(svc.validateAndConsume(code, QStringLiteral("bob")),   InviteResult::AlreadyUsed);
}

void TestInviteCodeService::releaseIsANoOpForAnUnknownCode() {
    InviteCodeService svc(path_);
    svc.release(QStringLiteral("NOPE-NOPE"));  // must not create a code
    QCOMPARE(svc.validateAndConsume(QStringLiteral("NOPE-NOPE"), QStringLiteral("alice")),
             InviteResult::NotFound);
}

void TestInviteCodeService::statePersistsAcrossInstances() {
    QString code;
    {
        InviteCodeService writer(path_);
        code = writer.generate();
    }
    {
        InviteCodeService reader(path_);        // simulates a server restart
        QCOMPARE(reader.validateAndConsume(code, QStringLiteral("alice")), InviteResult::Valid);
    }
    {
        InviteCodeService reader(path_);
        QCOMPARE(reader.validateAndConsume(code, QStringLiteral("bob")), InviteResult::AlreadyUsed);
    }
}

void TestInviteCodeService::forgetUserUnlinksOnlyThatAccount() {
    {
        InviteCodeService svc(path_);
        QCOMPARE(svc.validateAndConsume(svc.generate(), QStringLiteral("1001")), InviteResult::Valid);
        QCOMPARE(svc.validateAndConsume(svc.generate(), QStringLiteral("1002")), InviteResult::Valid);
        QCOMPARE(svc.validateAndConsume(svc.generate(), QStringLiteral("1001")), InviteResult::Valid);

        svc.forgetUser(QStringLiteral("1001"));
    }

    InviteCodeService reader(path_);
    QStringList usedBy;
    for (const auto& ic : reader.list()) {
        QVERIFY(ic.used);    // a code stays spent
        usedBy << ic.usedBy;
    }
    QCOMPARE(usedBy, (QStringList{ QString(), QStringLiteral("1002"), QString() }));
}

void TestInviteCodeService::codeFormatIsHumanReadable() {
    InviteCodeService svc(path_);

    for (int i = 0; i < 40; ++i) {
        const QString code = svc.generate();

        // 9 random characters with a separator inserted after the 4th, so the
        // shape is XXXX-XXXXX - 10 characters in total. The halves are
        // deliberately unequal; backup codes elsewhere use 5+5.
        QCOMPARE(code.size(), 10);
        QCOMPARE(code.at(4), QLatin1Char('-'));
        QCOMPARE(code.count(QLatin1Char('-')), 1);

        // These get read aloud and typed by hand, so ambiguous glyphs are
        // excluded. Asserted against the alphabet as implemented: 0, 1, I and
        // O are absent. NOTE: the comment on randomCode() also claims L is
        // excluded, but it is not - either the comment or the alphabet needs
        // correcting, and this test pins the current behaviour until it is.
        for (const QChar c : code) {
            if (c == QLatin1Char('-')) continue;
            QVERIFY2(c.isUpper() || c.isDigit(), qPrintable(code));
            QVERIFY2(!QStringLiteral("01IO").contains(c), qPrintable(code));
        }
    }
}

void TestInviteCodeService::generatedCodesAreDistinct() {
    InviteCodeService svc(path_);
    QSet<QString> seen;
    for (int i = 0; i < InviteCodeService::kMaxLive; ++i) seen.insert(svc.generate());
    QCOMPARE(seen.size(), InviteCodeService::kMaxLive);

    // As many as may wait at once: the next one waits for one of them to go.
    QVERIFY(svc.generate().isEmpty());
    QVERIFY(svc.revoke(*seen.begin()));
    QVERIFY(!svc.generate().isEmpty());
}

void TestInviteCodeService::oneCreatorCannotTakeTheWholePool() {
    InviteCodeService svc(path_);
    const QString spammer = QStringLiteral("7");
    for (int i = 0; i < InviteCodeService::kMaxLivePerCreator; ++i) QVERIFY(!svc.generate(72, spammer).isEmpty());
    QVERIFY(svc.generate(72, spammer).isEmpty());

    // Another member and the console still have room.
    QVERIFY(!svc.generate(72, QStringLiteral("8")).isEmpty());
    QVERIFY(!svc.generate(72).isEmpty());

    // A revoked one frees a place for its maker.
    const QString first = svc.live().first().code;
    QVERIFY(svc.revoke(first));
    QVERIFY(!svc.generate(72, spammer).isEmpty());
}

void TestInviteCodeService::creatorOfNamesWhoMadeAnUnusedCode() {
    InviteCodeService svc(path_);
    const QString mine = svc.generate(72, QStringLiteral("7"));
    const QString console = svc.generate(72);

    QVERIFY(svc.creatorOf(mine).has_value());
    QCOMPARE(*svc.creatorOf(mine), QStringLiteral("7"));
    QVERIFY(svc.creatorOf(console).has_value());
    QVERIFY(svc.creatorOf(console)->isEmpty());
    QVERIFY(!svc.creatorOf(QStringLiteral("ABCD-EFGHJ")).has_value());

    // A used one is nobody's to withdraw.
    QCOMPARE(svc.validateAndConsume(mine, QStringLiteral("42")), InviteResult::Valid);
    QVERIFY(!svc.creatorOf(mine).has_value());
}

QTEST_APPLESS_MAIN(TestInviteCodeService)
#include "tst_invitecodeservice.moc"
