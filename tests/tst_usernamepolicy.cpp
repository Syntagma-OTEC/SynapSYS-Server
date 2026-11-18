/**
 * @file tst_usernamepolicy.cpp
 * @brief What a username may be, and which names pass for each other.
 *
 * A display name may be anything, so the only thing standing between a
 * member and a moderator's name worn as their own is lookAlikeKey(): every
 * way of writing the same name on screen has to come out the same.
 */

#include <QtTest>
#include "src/shared/UsernamePolicy.h"

using namespace synapsys::utils;

class TestUsernamePolicy : public QObject {
    Q_OBJECT

private slots:
    void usernamesHaveOneShape() {
        QVERIFY(isValidUsername(QStringLiteral("mira")));
        QVERIFY(isValidUsername(QStringLiteral("ri.tsu_ko-1")));
        QVERIFY(!isValidUsername(QStringLiteral("ab")));
        QVERIFY(!isValidUsername(QStringLiteral(".mira")));
        QVERIFY(!isValidUsername(QStringLiteral("mis ato")));
        QVERIFY(!isValidUsername(QStringLiteral("0123456789abcdef0123456789abcdef")));
    }

    void aNameWrittenAnotherWayIsTheSameName() {
        const QString admin = lookAlikeKey(QStringLiteral("admin"));

        // Case, spacing and punctuation.
        QCOMPARE(lookAlikeKey(QStringLiteral("ADMIN")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("a d m i n")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("ad.min")), admin);

        // Letters and digits that pass for each other.
        QCOMPARE(lookAlikeKey(QStringLiteral("adrnin")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("adm1n")), admin);

        // Other scripts' look-alikes: Cyrillic а and і, Greek ι.
        QCOMPARE(lookAlikeKey(QStringLiteral("аdmin")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("admіn")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("admιn")), admin);

        // Accents, full-width and mathematical letters.
        QCOMPARE(lookAlikeKey(QStringLiteral("ádmín")), admin);
        QCOMPARE(lookAlikeKey(QStringLiteral("ａｄｍｉｎ")), admin);
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"\U0001D41A\U0001D41D\U0001D426\U0001D422\U0001D427")), admin);
    }

    void latinVariantsAndStrokesAreCaughtToo() {
        const QString admin = lookAlikeKey(QStringLiteral("admin"));
        const QString alice = lookAlikeKey(QStringLiteral("alice"));

        // Latin alpha and dotless i, small capitals, Armenian o.
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"\u0251dm\u0131n")), admin);
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"\u1D00\u1D05\u1D0D\u026A\u0274")), admin);
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"b\u0585b")), lookAlikeKey(QStringLiteral("bob")));

        // A stroke standing in for an l.
        QCOMPARE(lookAlikeKey(QStringLiteral("a|ice")), alice);
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"a\u2223ice")), alice);
    }

    void namesMixingLookAlikeScriptsAreTold() {
        QVERIFY(mixesLookAlikeScripts(QStringLiteral("аdmin")));                          // Cyrillic а among Latin
        QVERIFY(mixesLookAlikeScripts(QString::fromUcs4(U"b\u0585b")));                    // Armenian o among Latin
        QVERIFY(!mixesLookAlikeScripts(QStringLiteral("Mira Kessler")));
        QVERIFY(!mixesLookAlikeScripts(QStringLiteral("Иван Петров")));
        QVERIFY(!mixesLookAlikeScripts(QStringLiteral("Ζωή")));
        QVERIFY(!mixesLookAlikeScripts(QStringLiteral("Mika 日本")));
    }

    void capitalsOfOtherScriptsAreCaughtBeforeLowering() {
        // Greek capitals whose small letters look like other Latin letters, or none.
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ΝΟΑΗ")), lookAlikeKey(QStringLiteral("NOAH")));
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ΜΥΖΕ")), lookAlikeKey(QStringLiteral("myze")));
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ҮЕЅ")), lookAlikeKey(QStringLiteral("yes")));

        // Cherokee, capitals and small letters alike.
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ᎪᎠᎷ")), lookAlikeKey(QStringLiteral("adm")));
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ꭺꭰꮇ")), lookAlikeKey(QStringLiteral("adm")));
        QCOMPARE(lookAlikeKey(QString::fromUcs4(U"ᎻᎬ")), lookAlikeKey(QStringLiteral("he")));

        // Small Greek letters keep their own look: a lower-case name in Greek is not a Latin one.
        QVERIFY(lookAlikeKey(QStringLiteral("ζωή")) != lookAlikeKey(QStringLiteral("zoh")));
    }

    void differentNamesStayDifferent() {
        QVERIFY(lookAlikeKey(QStringLiteral("admin")) != lookAlikeKey(QStringLiteral("admins")));
        QVERIFY(lookAlikeKey(QStringLiteral("Mira Kessler")) != lookAlikeKey(QStringLiteral("mira")));
        QVERIFY(lookAlikeKey(QStringLiteral("日本")) != lookAlikeKey(QStringLiteral("中国")));

        // Nothing but marks and punctuation has no key at all.
        QVERIFY(lookAlikeKey(QStringLiteral("...")).isEmpty());
        QVERIFY(lookAlikeKey(QStringLiteral("  ")).isEmpty());
    }
};

QTEST_APPLESS_MAIN(TestUsernamePolicy)
#include "tst_usernamepolicy.moc"
