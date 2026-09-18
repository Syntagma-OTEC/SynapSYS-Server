/**
 * @file tst_role.cpp
 * @brief The role hierarchy and the action-permission matrix.
 *
 * Role.h is the single source of truth for "who can do what", included by
 * both the server (enforcement) and the client (UI gating). Every case below
 * is a privilege-escalation path if it regresses, and the whole matrix is
 * cheap enough to assert exhaustively - so it is.
 */

#include <QtTest>
#include "src/model/Role.h"

using namespace synapsys::model;

class TestRole : public QObject {
    Q_OBJECT

private slots:
    void stringRoundTrip_data();
    void stringRoundTrip();
    void unknownRoleStringFallsBackToMember_data();
    void unknownRoleStringFallsBackToMember();

    void roleAtLeastOrdering();

    void canTarget_data();
    void canTarget();

    void permissionMatrix_data();
    void permissionMatrix();

    void actionStringParsing_data();
    void actionStringParsing();

    void selfLockoutActions_data();
    void selfLockoutActions();
};

void TestRole::stringRoundTrip_data() {
    QTest::addColumn<QString>("text");
    QTest::addColumn<int>("role");
    QTest::newRow("member")        << QStringLiteral("member")        << int(Role::Member);
    QTest::newRow("moderator")     << QStringLiteral("moderator")     << int(Role::Moderator);
    QTest::newRow("administrator") << QStringLiteral("administrator") << int(Role::Administrator);
}

void TestRole::stringRoundTrip() {
    QFETCH(QString, text);
    QFETCH(int, role);
    QCOMPARE(int(roleFromString(text)), role);
    QCOMPARE(roleToString(static_cast<Role>(role)), text);
}

void TestRole::unknownRoleStringFallsBackToMember_data() {
    QTest::addColumn<QString>("text");
    // Anything unrecognised must land on the *least* privileged role.
    for (const char* s : { "", "Administrator", "ADMIN", "admin", "owner",
                            "mod", "Moderator", "root", "superuser" })
        QTest::newRow(*s ? s : "(empty)") << QString::fromLatin1(s);
}

void TestRole::unknownRoleStringFallsBackToMember() {
    QFETCH(QString, text);
    QCOMPARE(int(roleFromString(text)), int(Role::Member));
}

void TestRole::roleAtLeastOrdering() {
    QVERIFY(roleAtLeast(Role::Administrator, Role::Member));
    QVERIFY(roleAtLeast(Role::Administrator, Role::Moderator));
    QVERIFY(roleAtLeast(Role::Administrator, Role::Administrator));
    QVERIFY(roleAtLeast(Role::Moderator, Role::Member));
    QVERIFY(roleAtLeast(Role::Moderator, Role::Moderator));
    QVERIFY(roleAtLeast(Role::Member, Role::Member));

    QVERIFY(!roleAtLeast(Role::Member, Role::Moderator));
    QVERIFY(!roleAtLeast(Role::Member, Role::Administrator));
    QVERIFY(!roleAtLeast(Role::Moderator, Role::Administrator));
}

void TestRole::canTarget_data() {
    QTest::addColumn<int>("actor");
    QTest::addColumn<int>("target");
    QTest::addColumn<bool>("allowed");

    // Administrators may act on anyone, including other administrators.
    QTest::newRow("admin -> admin")  << int(Role::Administrator) << int(Role::Administrator) << true;
    QTest::newRow("admin -> mod")    << int(Role::Administrator) << int(Role::Moderator)     << true;
    QTest::newRow("admin -> member") << int(Role::Administrator) << int(Role::Member)        << true;

    // Everyone else may only act strictly downward.
    QTest::newRow("mod -> admin")    << int(Role::Moderator) << int(Role::Administrator) << false;
    QTest::newRow("mod -> mod")      << int(Role::Moderator) << int(Role::Moderator)     << false;
    QTest::newRow("mod -> member")   << int(Role::Moderator) << int(Role::Member)        << true;

    QTest::newRow("member -> admin")  << int(Role::Member) << int(Role::Administrator) << false;
    QTest::newRow("member -> mod")    << int(Role::Member) << int(Role::Moderator)     << false;
    QTest::newRow("member -> member") << int(Role::Member) << int(Role::Member)        << false;
}

void TestRole::canTarget() {
    QFETCH(int, actor);
    QFETCH(int, target);
    QFETCH(bool, allowed);
    QCOMPARE(roleCanTarget(static_cast<Role>(actor), static_cast<Role>(target)), allowed);
}

void TestRole::permissionMatrix_data() {
    QTest::addColumn<int>("role");
    QTest::addColumn<int>("action");
    QTest::addColumn<bool>("allowed");

    struct Row { const char* name; Role role; UserAction action; bool allowed; };
    static const Row rows[] = {
        // Administrators: everything.
        { "admin/promote",  Role::Administrator, UserAction::Promote, true  },
        { "admin/demote",   Role::Administrator, UserAction::Demote,  true  },
        { "admin/kick",     Role::Administrator, UserAction::Kick,    true  },
        { "admin/ban",      Role::Administrator, UserAction::Ban,     true  },
        { "admin/unban",    Role::Administrator, UserAction::Unban,   true  },
        { "admin/delete",   Role::Administrator, UserAction::Delete,  true  },
        { "admin/unknown",  Role::Administrator, UserAction::Unknown, false },

        // Moderators: moderation only - never role changes or deletion.
        { "mod/promote",    Role::Moderator, UserAction::Promote, false },
        { "mod/demote",     Role::Moderator, UserAction::Demote,  false },
        { "mod/kick",       Role::Moderator, UserAction::Kick,    true  },
        { "mod/ban",        Role::Moderator, UserAction::Ban,     true  },
        { "mod/unban",      Role::Moderator, UserAction::Unban,   true  },
        { "mod/delete",     Role::Moderator, UserAction::Delete,  false },
        { "mod/unknown",    Role::Moderator, UserAction::Unknown, false },

        // Members: nothing at all.
        { "member/promote", Role::Member, UserAction::Promote, false },
        { "member/demote",  Role::Member, UserAction::Demote,  false },
        { "member/kick",    Role::Member, UserAction::Kick,    false },
        { "member/ban",     Role::Member, UserAction::Ban,     false },
        { "member/unban",   Role::Member, UserAction::Unban,   false },
        { "member/delete",  Role::Member, UserAction::Delete,  false },
        { "member/unknown", Role::Member, UserAction::Unknown, false },
    };

    for (const Row& r : rows)
        QTest::newRow(r.name) << int(r.role) << int(r.action) << r.allowed;
}

void TestRole::permissionMatrix() {
    QFETCH(int, role);
    QFETCH(int, action);
    QFETCH(bool, allowed);
    QCOMPARE(roleCanPerform(static_cast<Role>(role), static_cast<UserAction>(action)), allowed);
}

void TestRole::actionStringParsing_data() {
    QTest::addColumn<QString>("text");
    QTest::addColumn<int>("action");
    QTest::newRow("promote") << QStringLiteral("promote") << int(UserAction::Promote);
    QTest::newRow("demote")  << QStringLiteral("demote")  << int(UserAction::Demote);
    QTest::newRow("kick")    << QStringLiteral("kick")    << int(UserAction::Kick);
    QTest::newRow("ban")     << QStringLiteral("ban")     << int(UserAction::Ban);
    QTest::newRow("unban")   << QStringLiteral("unban")   << int(UserAction::Unban);
    QTest::newRow("delete")  << QStringLiteral("delete")  << int(UserAction::Delete);
    // Unrecognised input must not fall through to a real action.
    QTest::newRow("empty")   << QString()                 << int(UserAction::Unknown);
    QTest::newRow("Promote") << QStringLiteral("Promote") << int(UserAction::Unknown);
    QTest::newRow("DELETE")  << QStringLiteral("DELETE")  << int(UserAction::Unknown);
    QTest::newRow("nonsense")<< QStringLiteral("destroy") << int(UserAction::Unknown);
}

void TestRole::actionStringParsing() {
    QFETCH(QString, text);
    QFETCH(int, action);
    QCOMPARE(int(userActionFromString(text)), action);
}

void TestRole::selfLockoutActions_data() {
    QTest::addColumn<int>("action");
    QTest::addColumn<bool>("locksSelfOut");
    QTest::newRow("demote")  << int(UserAction::Demote)  << true;
    QTest::newRow("kick")    << int(UserAction::Kick)    << true;
    QTest::newRow("ban")     << int(UserAction::Ban)     << true;
    QTest::newRow("delete")  << int(UserAction::Delete)  << true;
    QTest::newRow("promote") << int(UserAction::Promote) << false;
    QTest::newRow("unban")   << int(UserAction::Unban)   << false;
    QTest::newRow("unknown") << int(UserAction::Unknown) << false;
}

void TestRole::selfLockoutActions() {
    QFETCH(int, action);
    QFETCH(bool, locksSelfOut);
    QCOMPARE(isSelfLockoutAction(static_cast<UserAction>(action)), locksSelfOut);
}

QTEST_APPLESS_MAIN(TestRole)
#include "tst_role.moc"
